#include <jni.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <pthread.h>
#include <stdatomic.h>
#endif

#include "frida-core.h"

#ifdef _WIN32
typedef CRITICAL_SECTION fs_mutex_t;
typedef volatile LONG fs_atomic_int;

static INIT_ONCE g_frida_init_once = INIT_ONCE_STATIC_INIT;

static BOOL CALLBACK init_frida_once_win32(PINIT_ONCE once, PVOID param, PVOID *context) {
    (void)once;
    (void)param;
    (void)context;
    frida_init();
    return TRUE;
}

static void ensure_frida_initialized(void) {
    InitOnceExecuteOnce(&g_frida_init_once, init_frida_once_win32, NULL, NULL);
}

static inline void fs_mutex_init(fs_mutex_t *m) {
    InitializeCriticalSection(m);
}

static inline void fs_mutex_lock(fs_mutex_t *m) {
    EnterCriticalSection(m);
}

static inline void fs_mutex_unlock(fs_mutex_t *m) {
    LeaveCriticalSection(m);
}

static inline void fs_mutex_destroy(fs_mutex_t *m) {
    DeleteCriticalSection(m);
}

static inline void fs_atomic_init(fs_atomic_int *v, LONG initial) {
    *v = initial;
}

static inline void fs_atomic_inc(fs_atomic_int *v) {
    InterlockedIncrement(v);
}

static inline bool fs_atomic_dec_is_zero(fs_atomic_int *v) {
    return InterlockedDecrement(v) == 0;
}

#define fs_strdup _strdup
#else
typedef pthread_mutex_t fs_mutex_t;
typedef atomic_int fs_atomic_int;

static pthread_once_t g_frida_init_once = PTHREAD_ONCE_INIT;

static void init_frida_once(void) {
    frida_init();
}

static void ensure_frida_initialized(void) {
    pthread_once(&g_frida_init_once, init_frida_once);
}

static inline void fs_mutex_init(fs_mutex_t *m) {
    pthread_mutex_init(m, NULL);
}

static inline void fs_mutex_lock(fs_mutex_t *m) {
    pthread_mutex_lock(m);
}

static inline void fs_mutex_unlock(fs_mutex_t *m) {
    pthread_mutex_unlock(m);
}

static inline void fs_mutex_destroy(fs_mutex_t *m) {
    pthread_mutex_destroy(m);
}

static inline void fs_atomic_init(fs_atomic_int *v, int initial) {
    atomic_init(v, initial);
}

static inline void fs_atomic_inc(fs_atomic_int *v) {
    atomic_fetch_add_explicit(v, 1, memory_order_relaxed);
}

static inline bool fs_atomic_dec_is_zero(fs_atomic_int *v) {
    return atomic_fetch_sub_explicit(v, 1, memory_order_acq_rel) == 1;
}

#define fs_strdup strdup
#endif

static JavaVM *g_jvm = NULL;

typedef struct {
    fs_atomic_int refcount;
    fs_mutex_t lock;
    bool closing;
    FridaDeviceManager *manager;
    FridaDevice *device;
    FridaSession *session;
    FridaScript *script;
    gulong detached_handler_id;
    gulong message_handler_id;
    char *remote_address;
    guint target_pid;
    jobject callback_ref;
    jmethodID on_message_mid;
    jmethodID on_detached_mid;
} NativeSessionHandle;

static void handle_ref(NativeSessionHandle *handle) {
    if (handle != NULL) {
        fs_atomic_inc(&handle->refcount);
    }
}

static void handle_unref(NativeSessionHandle *handle) {
    if (handle == NULL) {
        return;
    }
    if (fs_atomic_dec_is_zero(&handle->refcount)) {
        free(handle->remote_address);
        handle->remote_address = NULL;
        fs_mutex_destroy(&handle->lock);
        free(handle);
    }
}

static void handle_closure_notify(gpointer data, GClosure *closure) {
    (void)closure;
    handle_unref((NativeSessionHandle *)data);
}

static const char *detach_reason_to_string(FridaSessionDetachReason reason) {
    switch (reason) {
        case FRIDA_SESSION_DETACH_REASON_APPLICATION_REQUESTED:
            return "application-requested";
        case FRIDA_SESSION_DETACH_REASON_PROCESS_REPLACED:
            return "process-replaced";
        case FRIDA_SESSION_DETACH_REASON_PROCESS_TERMINATED:
            return "process-terminated";
        case FRIDA_SESSION_DETACH_REASON_CONNECTION_TERMINATED:
            return "server-terminated";
        case FRIDA_SESSION_DETACH_REASON_DEVICE_LOST:
            return "device-lost";
        default:
            return "unknown-detach";
    }
}

static bool attach_jni_env(JNIEnv **out_env, bool *did_attach) {
    *out_env = NULL;
    *did_attach = false;
    if (g_jvm == NULL) {
        return false;
    }
    jint status = (*g_jvm)->GetEnv(g_jvm, (void **)out_env, JNI_VERSION_1_6);
    if (status == JNI_OK) {
        return true;
    }
    if (status == JNI_EDETACHED) {
#ifdef ANDROID
        if ((*g_jvm)->AttachCurrentThread(g_jvm, out_env, NULL) == JNI_OK) {
            *did_attach = true;
            return true;
        }
#else
        if ((*g_jvm)->AttachCurrentThread(g_jvm, (void **)out_env, NULL) == JNI_OK) {
            *did_attach = true;
            return true;
        }
#endif
    }
    return false;
}

static void detach_jni_env(bool did_attach) {
    if (did_attach && g_jvm != NULL) {
        (*g_jvm)->DetachCurrentThread(g_jvm);
    }
}

static jbyteArray utf8_to_jbyte_array(JNIEnv *env, const char *str) {
    if (str == NULL) {
        str = "";
    }
    size_t len = strlen(str);
    if (len > (size_t)INT32_MAX) {
        len = (size_t)INT32_MAX;
    }
    jbyteArray arr = (*env)->NewByteArray(env, (jsize)len);
    if (arr != NULL && len > 0) {
        (*env)->SetByteArrayRegion(env, arr, 0, (jsize)len, (const jbyte *)str);
    }
    return arr;
}

static void throw_runtime_exception(JNIEnv *env, const char *message) {
    jclass ex_cls = (*env)->FindClass(env, "java/lang/RuntimeException");
    if (ex_cls != NULL) {
        (*env)->ThrowNew(env, ex_cls, message != NULL ? message : "Unknown Frida native error");
        (*env)->DeleteLocalRef(env, ex_cls);
    }
}

static void on_script_message(
    FridaScript *script,
    const gchar *message,
    GBytes *data,
    gpointer user_data
) {
    (void)script;
    (void)data;
    NativeSessionHandle *handle = (NativeSessionHandle *)user_data;
    if (handle == NULL || message == NULL) {
        return;
    }

    handle_ref(handle);
    fs_mutex_lock(&handle->lock);
    if (handle->closing || handle->callback_ref == NULL || handle->on_message_mid == NULL) {
        fs_mutex_unlock(&handle->lock);
        handle_unref(handle);
        return;
    }

    JNIEnv *env = NULL;
    bool did_attach = false;
    if (attach_jni_env(&env, &did_attach)) {
        /* Deliver raw UTF-8 bytes to avoid Android ART Modified UTF-8 aborts on 4-byte emoji. */
        jbyteArray msg_bytes = utf8_to_jbyte_array(env, message);
        if (msg_bytes != NULL) {
            (*env)->CallVoidMethod(env, handle->callback_ref, handle->on_message_mid, msg_bytes);
            (*env)->DeleteLocalRef(env, msg_bytes);
        }
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
        }
        detach_jni_env(did_attach);
    }
    fs_mutex_unlock(&handle->lock);
    handle_unref(handle);
}

static void on_session_detached(
    FridaSession *session,
    FridaSessionDetachReason reason,
    FridaCrash *crash,
    gpointer user_data
) {
    (void)session;
    NativeSessionHandle *handle = (NativeSessionHandle *)user_data;
    if (handle == NULL) {
        return;
    }

    handle_ref(handle);
    fs_mutex_lock(&handle->lock);
    if (handle->closing || handle->callback_ref == NULL || handle->on_detached_mid == NULL) {
        fs_mutex_unlock(&handle->lock);
        handle_unref(handle);
        return;
    }

    const char *reason_str = detach_reason_to_string(reason);
    const char *crash_summary = (crash != NULL) ? frida_crash_get_summary(crash) : "";

    JNIEnv *env = NULL;
    bool did_attach = false;
    if (attach_jni_env(&env, &did_attach)) {
        jbyteArray j_reason = utf8_to_jbyte_array(env, reason_str);
        jbyteArray j_crash = utf8_to_jbyte_array(env, crash_summary != NULL ? crash_summary : "");
        if (j_reason != NULL && j_crash != NULL) {
            (*env)->CallVoidMethod(
                env,
                handle->callback_ref,
                handle->on_detached_mid,
                j_reason,
                j_crash
            );
        }
        if (j_reason != NULL) (*env)->DeleteLocalRef(env, j_reason);
        if (j_crash != NULL) (*env)->DeleteLocalRef(env, j_crash);
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
        }
        detach_jni_env(did_attach);
    }
    fs_mutex_unlock(&handle->lock);
    handle_unref(handle);
}

static guint find_running_pid(FridaDevice *device, const char *package_name, GError **error) {
    /* Check running processes first (fast, avoids PackageManager enumeration overhead). */
    FridaProcessList *procs = frida_device_enumerate_processes_sync(device, NULL, NULL, error);
    if (*error != NULL) {
        return 0;
    }
    guint found_pid = 0;
    gint proc_count = frida_process_list_size(procs);
    for (gint i = 0; i < proc_count; i++) {
        FridaProcess *proc = frida_process_list_get(procs, i);
        const gchar *name = frida_process_get_name(proc);
        if (name != NULL && strcmp(name, package_name) == 0) {
            found_pid = frida_process_get_pid(proc);
            g_object_unref(proc);
            break;
        }
        g_object_unref(proc);
    }
    frida_unref(procs);

    if (found_pid > 0) {
        return found_pid;
    }

    /* Fall back to application identifier matching. */
    FridaApplicationList *apps = frida_device_enumerate_applications_sync(device, NULL, NULL, error);
    if (*error != NULL) {
        return 0;
    }
    gint app_count = frida_application_list_size(apps);
    for (gint i = 0; i < app_count; i++) {
        FridaApplication *app = frida_application_list_get(apps, i);
        const gchar *ident = frida_application_get_identifier(app);
        guint pid = frida_application_get_pid(app);
        if (ident != NULL && strcmp(ident, package_name) == 0 && pid > 0) {
            found_pid = pid;
            g_object_unref(app);
            break;
        }
        g_object_unref(app);
    }
    frida_unref(apps);
    return found_pid;
}

static void release_session_and_script(NativeSessionHandle *handle) {
    if (handle == NULL) {
        return;
    }

    if (handle->script != NULL && handle->message_handler_id != 0) {
        g_signal_handler_disconnect(handle->script, handle->message_handler_id);
        handle->message_handler_id = 0;
    }
    if (handle->session != NULL && handle->detached_handler_id != 0) {
        g_signal_handler_disconnect(handle->session, handle->detached_handler_id);
        handle->detached_handler_id = 0;
    }

    GError *err = NULL;
    if (handle->script != NULL) {
        frida_script_unload_sync(handle->script, NULL, &err);
        g_clear_error(&err);
        frida_unref(handle->script);
        handle->script = NULL;
    }
    if (handle->session != NULL) {
        frida_session_detach_sync(handle->session, NULL, &err);
        g_clear_error(&err);
        frida_unref(handle->session);
        handle->session = NULL;
    }
}

static void destroy_handle(JNIEnv *env, NativeSessionHandle *handle, bool release_frida) {
    if (handle == NULL) {
        return;
    }

    /* Hold lock while setting closing & clearing callback_ref so no in-flight callback sees a deleted ref. */
    jobject cb_to_delete = NULL;
    fs_mutex_lock(&handle->lock);
    handle->closing = true;
    cb_to_delete = handle->callback_ref;
    handle->callback_ref = NULL;
    fs_mutex_unlock(&handle->lock);

    if (release_frida) {
        release_session_and_script(handle);
        GError *err = NULL;
        if (handle->device != NULL) {
            g_object_unref(handle->device);
            handle->device = NULL;
        }
        if (handle->manager != NULL) {
            if (handle->remote_address != NULL) {
                frida_device_manager_remove_remote_device_sync(
                    handle->manager,
                    handle->remote_address,
                    NULL,
                    &err
                );
                g_clear_error(&err);
            }
            frida_device_manager_close_sync(handle->manager, NULL, &err);
            g_clear_error(&err);
            frida_unref(handle->manager);
            handle->manager = NULL;
        }
    }

    if (cb_to_delete != NULL && env != NULL) {
        (*env)->DeleteGlobalRef(env, cb_to_delete);
    }

    /* Release the owner reference; memory & mutex are freed only once all GLib closures also unref. */
    handle_unref(handle);
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)reserved;
    g_jvm = vm;
    ensure_frida_initialized();
    return JNI_VERSION_1_6;
}

JNIEXPORT void JNICALL JNI_OnUnload(JavaVM *vm, void *reserved) {
    (void)vm;
    (void)reserved;
    g_jvm = NULL;
}

JNIEXPORT jstring JNICALL
Java_com_fridascope_engine_jni_FridaNativeBridge_nativeGetFridaVersion(
    JNIEnv *env,
    jobject thiz
) {
    (void)thiz;
    ensure_frida_initialized();
    const gchar *ver = frida_version_string();
    return (*env)->NewStringUTF(env, ver != NULL ? ver : "unknown");
}

JNIEXPORT jstring JNICALL
Java_com_fridascope_engine_jni_FridaNativeBridge_nativePingServer(
    JNIEnv *env,
    jobject thiz,
    jstring j_address
) {
    (void)thiz;
    ensure_frida_initialized();

    if (j_address == NULL) {
        throw_runtime_exception(env, "Remote address must not be null");
        return NULL;
    }
    const char *address = (*env)->GetStringUTFChars(env, j_address, NULL);
    if (address == NULL) {
        throw_runtime_exception(env, "Failed to read remote address string");
        return NULL;
    }

    GError *error = NULL;
    FridaDeviceManager *manager = frida_device_manager_new();
    FridaRemoteDeviceOptions *remote_opts = frida_remote_device_options_new();
    FridaDevice *device = frida_device_manager_add_remote_device_sync(
        manager,
        address,
        remote_opts,
        NULL,
        &error
    );
    g_clear_object(&remote_opts);

    if (error != NULL || device == NULL) {
        char buf[512];
        snprintf(
            buf,
            sizeof(buf),
            "Failed to connect to frida-server at %s: %s",
            address,
            error != NULL ? error->message : "unknown error"
        );
        g_clear_error(&error);
        if (device != NULL) {
            g_object_unref(device);
        }
        frida_device_manager_close_sync(manager, NULL, &error);
        g_clear_error(&error);
        frida_unref(manager);
        (*env)->ReleaseStringUTFChars(env, j_address, address);
        throw_runtime_exception(env, buf);
        return NULL;
    }

    FridaProcessList *procs = frida_device_enumerate_processes_sync(device, NULL, NULL, &error);
    if (error != NULL || procs == NULL) {
        char buf[512];
        snprintf(
            buf,
            sizeof(buf),
            "Connected to %s but failed to query processes: %s",
            address,
            error != NULL ? error->message : "unknown error"
        );
        g_clear_error(&error);
        if (procs != NULL) {
            frida_unref(procs);
        }
        g_object_unref(device);
        frida_device_manager_remove_remote_device_sync(manager, address, NULL, &error);
        g_clear_error(&error);
        frida_device_manager_close_sync(manager, NULL, &error);
        g_clear_error(&error);
        frida_unref(manager);
        (*env)->ReleaseStringUTFChars(env, j_address, address);
        throw_runtime_exception(env, buf);
        return NULL;
    }

    gint count = frida_process_list_size(procs);
    frida_unref(procs);
    g_object_unref(device);
    frida_device_manager_remove_remote_device_sync(manager, address, NULL, &error);
    g_clear_error(&error);
    frida_device_manager_close_sync(manager, NULL, &error);
    g_clear_error(&error);
    frida_unref(manager);
    (*env)->ReleaseStringUTFChars(env, j_address, address);

    char summary[160];
    snprintf(summary, sizeof(summary), "ok:%d", count);
    return (*env)->NewStringUTF(env, summary);
}

static void append_json_escaped(GString *out, const char *str) {
    g_string_append_c(out, '"');
    if (str != NULL) {
        for (const unsigned char *p = (const unsigned char *)str; *p != '\0'; p++) {
            unsigned char c = *p;
            switch (c) {
                case '"':
                    g_string_append(out, "\\\"");
                    break;
                case '\\':
                    g_string_append(out, "\\\\");
                    break;
                case '\b':
                    g_string_append(out, "\\b");
                    break;
                case '\f':
                    g_string_append(out, "\\f");
                    break;
                case '\n':
                    g_string_append(out, "\\n");
                    break;
                case '\r':
                    g_string_append(out, "\\r");
                    break;
                case '\t':
                    g_string_append(out, "\\t");
                    break;
                default:
                    if (c < 0x20) {
                        g_string_append_printf(out, "\\u%04x", (unsigned int)c);
                    } else {
                        g_string_append_c(out, (gchar)c);
                    }
                    break;
            }
        }
    }
    g_string_append_c(out, '"');
}

JNIEXPORT jbyteArray JNICALL
Java_com_fridascope_engine_jni_FridaNativeBridge_nativeEnumerateRunningProcessesUtf8(
    JNIEnv *env,
    jobject thiz,
    jstring j_address
) {
    (void)thiz;
    ensure_frida_initialized();

    if (j_address == NULL) {
        throw_runtime_exception(env, "Remote address must not be null");
        return NULL;
    }
    const char *address = (*env)->GetStringUTFChars(env, j_address, NULL);
    if (address == NULL) {
        throw_runtime_exception(env, "Failed to read remote address string");
        return NULL;
    }

    GError *error = NULL;
    FridaDeviceManager *manager = frida_device_manager_new();
    FridaRemoteDeviceOptions *remote_opts = frida_remote_device_options_new();
    FridaDevice *device = frida_device_manager_add_remote_device_sync(
        manager,
        address,
        remote_opts,
        NULL,
        &error
    );
    g_clear_object(&remote_opts);

    if (error != NULL || device == NULL) {
        char buf[512];
        snprintf(
            buf,
            sizeof(buf),
            "Failed to connect to frida-server at %s: %s",
            address,
            error != NULL ? error->message : "unknown error"
        );
        g_clear_error(&error);
        if (device != NULL) {
            g_object_unref(device);
        }
        frida_device_manager_close_sync(manager, NULL, &error);
        g_clear_error(&error);
        frida_unref(manager);
        (*env)->ReleaseStringUTFChars(env, j_address, address);
        throw_runtime_exception(env, buf);
        return NULL;
    }

    FridaProcessList *procs = frida_device_enumerate_processes_sync(device, NULL, NULL, &error);
    if (error != NULL || procs == NULL) {
        char buf[512];
        snprintf(
            buf,
            sizeof(buf),
            "Connected to %s but failed to enumerate processes: %s",
            address,
            error != NULL ? error->message : "unknown error"
        );
        g_clear_error(&error);
        if (procs != NULL) {
            frida_unref(procs);
        }
        g_object_unref(device);
        frida_device_manager_remove_remote_device_sync(manager, address, NULL, &error);
        g_clear_error(&error);
        frida_device_manager_close_sync(manager, NULL, &error);
        g_clear_error(&error);
        frida_unref(manager);
        (*env)->ReleaseStringUTFChars(env, j_address, address);
        throw_runtime_exception(env, buf);
        return NULL;
    }

    /* Best-effort application enumeration to attach Android package identifiers by PID. */
    GHashTable *pid_to_ident = g_hash_table_new_full(g_direct_hash, g_direct_equal, NULL, g_free);
    GError *app_error = NULL;
    FridaApplicationList *apps = frida_device_enumerate_applications_sync(device, NULL, NULL, &app_error);
    if (app_error != NULL) {
        g_clear_error(&app_error);
    }
    if (apps != NULL) {
        gint app_count = frida_application_list_size(apps);
        for (gint i = 0; i < app_count; i++) {
            FridaApplication *app = frida_application_list_get(apps, i);
            guint app_pid = frida_application_get_pid(app);
            const gchar *ident = frida_application_get_identifier(app);
            if (app_pid > 0 && ident != NULL && ident[0] != '\0') {
                g_hash_table_replace(pid_to_ident, GUINT_TO_POINTER(app_pid), g_strdup(ident));
            }
            g_object_unref(app);
        }
        frida_unref(apps);
    }

    GString *json_out = g_string_sized_new(4096);
    g_string_append_c(json_out, '[');
    gint proc_count = frida_process_list_size(procs);
    for (gint i = 0; i < proc_count; i++) {
        FridaProcess *proc = frida_process_list_get(procs, i);
        guint pid = frida_process_get_pid(proc);
        const gchar *name = frida_process_get_name(proc);
        const gchar *ident = (const gchar *)g_hash_table_lookup(pid_to_ident, GUINT_TO_POINTER(pid));

        if (i > 0) {
            g_string_append_c(json_out, ',');
        }
        g_string_append_printf(json_out, "{\"pid\":%u,\"name\":", pid);
        append_json_escaped(json_out, name != NULL ? name : "");
        if (ident != NULL && ident[0] != '\0') {
            g_string_append(json_out, ",\"identifier\":");
            append_json_escaped(json_out, ident);
        }
        g_string_append_c(json_out, '}');
        g_object_unref(proc);
    }
    g_string_append_c(json_out, ']');

    size_t len = json_out->len;
    if (len > (size_t)INT32_MAX) {
        len = (size_t)INT32_MAX;
    }
    jbyteArray result = (*env)->NewByteArray(env, (jsize)len);
    if (result != NULL && len > 0) {
        (*env)->SetByteArrayRegion(env, result, 0, (jsize)len, (const jbyte *)json_out->str);
    }

    g_string_free(json_out, TRUE);
    g_hash_table_unref(pid_to_ident);
    frida_unref(procs);
    g_object_unref(device);
    frida_device_manager_remove_remote_device_sync(manager, address, NULL, &error);
    g_clear_error(&error);
    frida_device_manager_close_sync(manager, NULL, &error);
    g_clear_error(&error);
    frida_unref(manager);
    (*env)->ReleaseStringUTFChars(env, j_address, address);
    return result;
}

JNIEXPORT jlong JNICALL
Java_com_fridascope_engine_jni_FridaNativeBridge_nativeStartSession(
    JNIEnv *env,
    jobject thiz,
    jstring j_address,
    jstring j_package_name,
    jboolean j_spawn_mode,
    jstring j_script_source,
    jobject j_callback
) {
    (void)thiz;
    ensure_frida_initialized();

    if (j_address == NULL || j_package_name == NULL || j_script_source == NULL || j_callback == NULL) {
        throw_runtime_exception(env, "Invalid null argument to nativeStartSession");
        return 0;
    }

    const char *address = (*env)->GetStringUTFChars(env, j_address, NULL);
    const char *package_name = (*env)->GetStringUTFChars(env, j_package_name, NULL);
    const char *script_source = (*env)->GetStringUTFChars(env, j_script_source, NULL);

    if (address == NULL || package_name == NULL || script_source == NULL) {
        if (address) (*env)->ReleaseStringUTFChars(env, j_address, address);
        if (package_name) (*env)->ReleaseStringUTFChars(env, j_package_name, package_name);
        if (script_source) (*env)->ReleaseStringUTFChars(env, j_script_source, script_source);
        throw_runtime_exception(env, "Failed to read string arguments to nativeStartSession");
        return 0;
    }

    NativeSessionHandle *handle = (NativeSessionHandle *)calloc(1, sizeof(NativeSessionHandle));
    if (handle == NULL) {
        (*env)->ReleaseStringUTFChars(env, j_address, address);
        (*env)->ReleaseStringUTFChars(env, j_package_name, package_name);
        (*env)->ReleaseStringUTFChars(env, j_script_source, script_source);
        throw_runtime_exception(env, "Out of memory allocating NativeSessionHandle");
        return 0;
    }

    fs_atomic_init(&handle->refcount, 1);
    fs_mutex_init(&handle->lock);
    handle->remote_address = fs_strdup(address);
    handle->callback_ref = (*env)->NewGlobalRef(env, j_callback);
    jclass cb_cls = (*env)->GetObjectClass(env, j_callback);
    handle->on_message_mid = (*env)->GetMethodID(env, cb_cls, "onScriptMessageUtf8", "([B)V");
    handle->on_detached_mid = (*env)->GetMethodID(
        env,
        cb_cls,
        "onSessionDetachedUtf8",
        "([B[B)V"
    );
    (*env)->DeleteLocalRef(env, cb_cls);

    if (handle->remote_address == NULL || handle->callback_ref == NULL || handle->on_message_mid == NULL || handle->on_detached_mid == NULL) {
        (*env)->ReleaseStringUTFChars(env, j_address, address);
        (*env)->ReleaseStringUTFChars(env, j_package_name, package_name);
        (*env)->ReleaseStringUTFChars(env, j_script_source, script_source);
        destroy_handle(env, handle, false);
        throw_runtime_exception(env, "Failed to initialize NativeSessionHandle or bind JNI callbacks");
        return 0;
    }

    GError *error = NULL;
    bool spawned_and_paused = false;
    char err_buf[512];
    snprintf(err_buf, sizeof(err_buf), "%s", "Failed to start Frida session");

    handle->manager = frida_device_manager_new();
    FridaRemoteDeviceOptions *remote_opts = frida_remote_device_options_new();
    handle->device = frida_device_manager_add_remote_device_sync(
        handle->manager,
        address,
        remote_opts,
        NULL,
        &error
    );
    g_clear_object(&remote_opts);
    if (error != NULL || handle->device == NULL) {
        snprintf(
            err_buf,
            sizeof(err_buf),
            "Failed to connect to frida-server at %s: %s",
            address,
            error != NULL ? error->message : "unknown error"
        );
        g_clear_error(&error);
        goto fail_with_message;
    }

    if (j_spawn_mode) {
        FridaSpawnOptions *spawn_opts = frida_spawn_options_new();
        handle->target_pid = frida_device_spawn_sync(
            handle->device,
            package_name,
            spawn_opts,
            NULL,
            &error
        );
        g_clear_object(&spawn_opts);
        if (error != NULL || handle->target_pid == 0) {
            snprintf(
                err_buf,
                sizeof(err_buf),
                "Failed to spawn %s: %s",
                package_name,
                error != NULL ? error->message : "pid 0"
            );
            g_clear_error(&error);
            goto fail_with_message;
        }
        spawned_and_paused = true;
    } else {
        handle->target_pid = find_running_pid(handle->device, package_name, &error);
        if (error != NULL) {
            snprintf(err_buf, sizeof(err_buf), "Failed to locate running package %s: %s", package_name, error->message);
            g_clear_error(&error);
            goto fail_with_message;
        }
        if (handle->target_pid == 0) {
            snprintf(
                err_buf,
                sizeof(err_buf),
                "Package %s is not currently running. Launch it first or use Spawn mode.",
                package_name
            );
            goto fail_with_message;
        }
    }

    handle->session = frida_device_attach_sync(handle->device, handle->target_pid, NULL, NULL, &error);
    if (error != NULL || handle->session == NULL) {
        snprintf(
            err_buf,
            sizeof(err_buf),
            "Failed to attach to %s (pid %u): %s",
            package_name,
            handle->target_pid,
            error != NULL ? error->message : "unknown error"
        );
        g_clear_error(&error);
        goto fail_with_message;
    }

    handle_ref(handle);
    handle->detached_handler_id = g_signal_connect_data(
        handle->session,
        "detached",
        G_CALLBACK(on_session_detached),
        handle,
        handle_closure_notify,
        0
    );

    FridaScriptOptions *script_opts = frida_script_options_new();
    frida_script_options_set_name(script_opts, "fridascope-agent");
    frida_script_options_set_runtime(script_opts, FRIDA_SCRIPT_RUNTIME_QJS);

    handle->script = frida_session_create_script_sync(
        handle->session,
        script_source,
        script_opts,
        NULL,
        &error
    );
    g_clear_object(&script_opts);
    if (error != NULL || handle->script == NULL) {
        snprintf(
            err_buf,
            sizeof(err_buf),
            "Failed to create Frida script: %s",
            error != NULL ? error->message : "unknown error"
        );
        g_clear_error(&error);
        goto fail_with_message;
    }

    handle_ref(handle);
    handle->message_handler_id = g_signal_connect_data(
        handle->script,
        "message",
        G_CALLBACK(on_script_message),
        handle,
        handle_closure_notify,
        0
    );

    frida_script_load_sync(handle->script, NULL, &error);
    if (error != NULL) {
        snprintf(err_buf, sizeof(err_buf), "Failed to load Frida script: %s", error->message);
        g_clear_error(&error);
        goto fail_with_message;
    }

    if (spawned_and_paused) {
        frida_device_resume_sync(handle->device, handle->target_pid, NULL, &error);
        if (error != NULL) {
            snprintf(
                err_buf,
                sizeof(err_buf),
                "Hooks loaded but failed to resume spawned process %u: %s",
                handle->target_pid,
                error->message
            );
            g_clear_error(&error);
            goto fail_with_message;
        }
        spawned_and_paused = false;
    }

    (*env)->ReleaseStringUTFChars(env, j_address, address);
    (*env)->ReleaseStringUTFChars(env, j_package_name, package_name);
    (*env)->ReleaseStringUTFChars(env, j_script_source, script_source);
    return (jlong)(uintptr_t)handle;

fail_with_message: {
        /* Detach broken script/session FIRST before resuming/killing any paused spawned target. */
        fs_mutex_lock(&handle->lock);
        handle->closing = true;
        fs_mutex_unlock(&handle->lock);
        release_session_and_script(handle);

        if (spawned_and_paused && handle->device != NULL && handle->target_pid != 0) {
            GError *rollback_err = NULL;
            frida_device_resume_sync(handle->device, handle->target_pid, NULL, &rollback_err);
            if (rollback_err != NULL) {
                g_clear_error(&rollback_err);
                frida_device_kill_sync(handle->device, handle->target_pid, NULL, &rollback_err);
                g_clear_error(&rollback_err);
            }
        }
        (*env)->ReleaseStringUTFChars(env, j_address, address);
        (*env)->ReleaseStringUTFChars(env, j_package_name, package_name);
        (*env)->ReleaseStringUTFChars(env, j_script_source, script_source);
        destroy_handle(env, handle, true);
        throw_runtime_exception(env, err_buf);
        return 0;
    }
}

JNIEXPORT jint JNICALL
Java_com_fridascope_engine_jni_FridaNativeBridge_nativeGetSessionPid(
    JNIEnv *env,
    jobject thiz,
    jlong j_handle
) {
    (void)env;
    (void)thiz;
    NativeSessionHandle *handle = (NativeSessionHandle *)(uintptr_t)j_handle;
    if (handle == NULL) {
        return 0;
    }
    return (jint)handle->target_pid;
}

JNIEXPORT void JNICALL
Java_com_fridascope_engine_jni_FridaNativeBridge_nativePostMessage(
    JNIEnv *env,
    jobject thiz,
    jlong j_handle,
    jstring j_message_json
) {
    (void)thiz;
    NativeSessionHandle *handle = (NativeSessionHandle *)(uintptr_t)j_handle;
    if (handle == NULL || handle->script == NULL || j_message_json == NULL) {
        return;
    }
    const char *msg = (*env)->GetStringUTFChars(env, j_message_json, NULL);
    if (msg != NULL) {
        frida_script_post(handle->script, msg, NULL);
        (*env)->ReleaseStringUTFChars(env, j_message_json, msg);
    }
}

JNIEXPORT void JNICALL
Java_com_fridascope_engine_jni_FridaNativeBridge_nativeStopSession(
    JNIEnv *env,
    jobject thiz,
    jlong j_handle
) {
    (void)thiz;
    NativeSessionHandle *handle = (NativeSessionHandle *)(uintptr_t)j_handle;
    if (handle == NULL) {
        return;
    }
    destroy_handle(env, handle, true);
}
