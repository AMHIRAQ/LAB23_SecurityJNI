#include <jni.h>
#include <string>
#include <fstream>
#include <sys/system_properties.h>
#include <unistd.h>
#include <android/log.h>

#define LOG_TAG "SECURITY_JNI"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, LOG_TAG, __VA_ARGS__)


// 1) Détection de root (vérification du chemin de "su")
extern "C"
JNIEXPORT jboolean JNICALL
Java_com_example_securityjni_MainActivity_isDeviceRooted(
        JNIEnv* env,
        jobject /* this */) {

    LOGI("Verification root en cours...");

    const char* paths[] = {
            "/system/bin/su",
            "/system/xbin/su",
            "/sbin/su",
            "/system/app/Superuser.apk",
            "/system/etc/init.d/99SuperSUDaemon",
            "/data/local/tmp/su",
            "/data/local/su"
    };

    int nbPaths = sizeof(paths) / sizeof(paths[0]);

    for (int i = 0; i < nbPaths; i++) {
        if (access(paths[i], F_OK) == 0) {
            LOGW("Root detecte : %s existe", paths[i]);
            return JNI_TRUE;
        }
    }

    LOGI("Aucun signe de root detecte");
    return JNI_FALSE;
}


// 2) Détection d'émulateur (lecture des system properties)
extern "C"
JNIEXPORT jboolean JNICALL
Java_com_example_securityjni_MainActivity_isEmulator(
        JNIEnv* env,
        jobject /* this */) {

    LOGI("Verification emulateur en cours...");

    char value[PROP_VALUE_MAX] = {0};

    // Vérifier ro.kernel.qemu (présent sur les émulateurs)
    if (__system_property_get("ro.kernel.qemu", value) > 0) {
        if (strcmp(value, "1") == 0) {
            LOGW("Emulateur detecte : ro.kernel.qemu = 1");
            return JNI_TRUE;
        }
    }

    // Vérifier ro.product.model
    if (__system_property_get("ro.product.model", value) > 0) {
        std::string model(value);
        if (model.find("sdk") != std::string::npos ||
            model.find("Emulator") != std::string::npos ||
            model.find("Android SDK") != std::string::npos) {
            LOGW("Emulateur detecte : modele = %s", value);
            return JNI_TRUE;
        }
    }

    // Vérifier ro.product.manufacturer
    if (__system_property_get("ro.product.manufacturer", value) > 0) {
        if (strcmp(value, "Genymotion") == 0 ||
            strcmp(value, "unknown") == 0) {
            LOGW("Emulateur detecte : manufacturer = %s", value);
            return JNI_TRUE;
        }
    }

    LOGI("Pas d'emulateur detecte");
    return JNI_FALSE;
}


// 3) Détection de débogueur attaché
extern "C"
JNIEXPORT jboolean JNICALL
Java_com_example_securityjni_MainActivity_isDebuggerAttached(
        JNIEnv* env,
        jobject /* this */) {

    LOGI("Verification debugger en cours...");

    std::ifstream status("/proc/self/status");
    std::string line;

    while (std::getline(status, line)) {
        if (line.find("TracerPid:") != std::string::npos) {
            // Extraire le PID après "TracerPid:"
            std::string pidStr = line.substr(10);

            // Trim
            size_t start = pidStr.find_first_not_of(" \t");
            if (start != std::string::npos) {
                pidStr = pidStr.substr(start);
            }

            int pid = atoi(pidStr.c_str());
            if (pid != 0) {
                LOGW("Debugger detecte : TracerPid = %d", pid);
                return JNI_TRUE;
            }
        }
    }

    LOGI("Aucun debugger detecte");
    return JNI_FALSE;
}


// 4) Vérification d'intégrité par hash simple (somme de contrôle)
extern "C"
JNIEXPORT jint JNICALL
Java_com_example_securityjni_MainActivity_computeChecksum(
        JNIEnv* env,
        jobject /* this */,
        jstring javaInput) {

    if (javaInput == nullptr) {
        LOGE("Input null");
        return -1;
    }

    const char* chars = env->GetStringUTFChars(javaInput, nullptr);
    if (chars == nullptr) {
        LOGE("Impossible de lire l'input");
        return -2;
    }

    // Algorithme simple : somme des codes ASCII modulo 65536
    long checksum = 0;
    for (int i = 0; chars[i] != '\0'; i++) {
        checksum = (checksum + (unsigned char)chars[i] * (i + 1)) % 65536;
    }

    env->ReleaseStringUTFChars(javaInput, chars);

    LOGI("Checksum calcule = %ld", checksum);
    return (jint)checksum;
}


// 5) Validation d'un mot de passe (règles de sécurité)
extern "C"
JNIEXPORT jint JNICALL
Java_com_example_securityjni_MainActivity_validatePassword(
        JNIEnv* env,
        jobject /* this */,
        jstring javaPassword) {

    if (javaPassword == nullptr) {
        return 0; // invalide
    }

    const char* pwd = env->GetStringUTFChars(javaPassword, nullptr);
    if (pwd == nullptr) {
        return 0;
    }

    int length = 0;
    bool hasUpper = false;
    bool hasLower = false;
    bool hasDigit = false;
    bool hasSpecial = false;

    for (int i = 0; pwd[i] != '\0'; i++) {
        length++;
        char c = pwd[i];
        if (c >= 'A' && c <= 'Z') hasUpper = true;
        else if (c >= 'a' && c <= 'z') hasLower = true;
        else if (c >= '0' && c <= '9') hasDigit = true;
        else hasSpecial = true;
    }

    env->ReleaseStringUTFChars(javaPassword, pwd);

    // Calcul du score (0 à 5)
    int score = 0;
    if (length >= 8) score++;
    if (length >= 12) score++;
    if (hasUpper && hasLower) score++;
    if (hasDigit) score++;
    if (hasSpecial) score++;

    LOGI("Mot de passe valide : score = %d/5", score);
    return score;
}


// 6) Vérification globale de sécurité (combine toutes les vérifs)
extern "C"
JNIEXPORT jstring JNICALL
Java_com_example_securityjni_MainActivity_runSecurityCheck(
        JNIEnv* env,
        jobject /* this */) {

    LOGI("=== Verification globale de securite ===");

    std::string report = "Rapport de securite :\n";

    // Root
    bool rooted = false;
    const char* suPaths[] = {"/system/bin/su", "/system/xbin/su", "/sbin/su"};
    for (int i = 0; i < 3; i++) {
        if (access(suPaths[i], F_OK) == 0) {
            rooted = true;
            break;
        }
    }
    report += rooted ? "- Root: DETECTE (risque)\n" : "- Root: OK\n";

    // Emulateur
    char value[PROP_VALUE_MAX] = {0};
    bool emulator = false;
    if (__system_property_get("ro.kernel.qemu", value) > 0) {
        if (strcmp(value, "1") == 0) emulator = true;
    }
    report += emulator ? "- Emulateur: DETECTE\n" : "- Emulateur: OK\n";

    // Debugger
    std::ifstream status("/proc/self/status");
    std::string line;
    bool debugged = false;
    while (std::getline(status, line)) {
        if (line.find("TracerPid:") != std::string::npos) {
            std::string pidStr = line.substr(10);
            int pid = atoi(pidStr.c_str());
            if (pid != 0) debugged = true;
            break;
        }
    }
    report += debugged ? "- Debugger: ATTACHE (risque)\n" : "- Debugger: OK\n";

    // Verdict final
    if (rooted || emulator || debugged) {
        report += "\nVerdict : Environnement NON SECURISE";
    } else {
        report += "\nVerdict : Environnement SECURISE";
    }

    LOGI("Rapport genere");
    return env->NewStringUTF(report.c_str());
}