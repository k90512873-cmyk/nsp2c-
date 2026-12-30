#include <jni.h>
#include <string>
#include <vector>
#include <unistd.h>
#include "key_store.h"
#include "switch_formats.h"
#include "arm64_lifter.h"

namespace {
KeyStore g_keyStore;
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_nsp2cpp_recompiler_MainActivity_nativeLoadKeys(
        JNIEnv* env,
        jobject /* this */,
        jstring keysDirPath) {

    const char* pathCStr = env->GetStringUTFChars(keysDirPath, nullptr);
    std::string dirPath(pathCStr);
    env->ReleaseStringUTFChars(keysDirPath, pathCStr);

    std::string err;
    if (!g_keyStore.loadFromDirectory(dirPath, err)) {
        return env->NewStringUTF(err.c_str());
    }
    return env->NewStringUTF("OK");
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_nsp2cpp_recompiler_MainActivity_nativeInspectPackage(
        JNIEnv* env,
        jobject /* this */,
        jint fd,
        jstring fileName) {

    const char* nameCStr = env->GetStringUTFChars(fileName, nullptr);
    std::string name(nameCStr);
    env->ReleaseStringUTFChars(fileName, nameCStr);

    std::string summary;
    SwitchPackageParser::inspectNspPackage(fd, g_keyStore, summary);
    close(fd);

    return env->NewStringUTF(summary.c_str());
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_nsp2cpp_recompiler_MainActivity_nativeRecompileBatch(
        JNIEnv* env,
        jobject /* this */,
        jintArray fdsArray,
        jobjectArray namesArray,
        jstring outputDirPath) {

    const char* outCStr = env->GetStringUTFChars(outputDirPath, nullptr);
    std::string outDir(outCStr);
    env->ReleaseStringUTFChars(outputDirPath, outCStr);

    jsize count = env->GetArrayLength(fdsArray);
    jint* fds = env->GetIntArrayElements(fdsArray, nullptr);

    std::string fullLog;
    ExtractedExeFs baseExeFs;
    bool hasBaseCode = false;

    for (jsize i = 0; i < count; ++i) {
        auto jName = static_cast<jstring>(env->GetObjectArrayElement(namesArray, i));
        const char* nCStr = env->GetStringUTFChars(jName, nullptr);
        std::string fname(nCStr);
        env->ReleaseStringUTFChars(jName, nCStr);

        int fd = fds[i];
        if (fd < 0) continue;

        fullLog += ">>> Обработка: " + fname + "\n";
        ExtractedExeFs currentExe;
        if (SwitchPackageParser::extractFromNsp(fd, g_keyStore, outDir + "/romfs", currentExe, fullLog)) {
            if (!currentExe.mainNso.empty()) {
                baseExeFs = std::move(currentExe);
                hasBaseCode = true;
            }
        }
        close(fd);
    }

    env->ReleaseIntArrayElements(fdsArray, fds, 0);

    if (!hasBaseCode) {
        fullLog += "\n[ОШИБКА] Ни в одном из импортированных контейнеров не найден исполняемый файл ExeFS/main.\n";
        return env->NewStringUTF(fullLog.c_str());
    }

    std::vector<uint8_t> textSection;
    uint64_t textBase = 0;
    std::string err;

    if (!SwitchPackageParser::decompressNsoToFlatImage(baseExeFs.mainNso, textSection, textBase, err)) {
        fullLog += "\n[ОШИБКА NSO0] " + err + "\n";
        return env->NewStringUTF(fullLog.c_str());
    }

    std::string liftStats;
    if (!Arm64StaticLifter::liftTextSectionToCppProject(textSection, textBase, baseExeFs.titleId, outDir, liftStats)) {
        fullLog += "\n[ОШИБКА ЛИФТЕРА] Не удалось сгенерировать C++ проект.\n";
        return env->NewStringUTF(fullLog.c_str());
    }

    fullLog += "\n=== РЕКОМПИЛЯЦИЯ УСПЕШНО ЗАВЕРШЕНА ===\n" + liftStats;
    return env->NewStringUTF(fullLog.c_str());
}
