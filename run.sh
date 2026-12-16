#!/usr/bin/env bash
# Build and run pam_deskknock (Android app + Linux module/tools).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DO_ANDROID=0
DO_LINUX=0
RUN_TESTS=0
BUILD_ONLY=0
INSTALL_LINUX=0
SERIAL="${ANDROID_SERIAL:-}"
CONNECT=""

usage() {
    cat <<'USAGE'
Usage: ./run.sh [options]

By default builds the Android APK and the Linux module/tools, and
installs/launches the APK on the connected adb device when one is found.

Modes (default: both):
  --android             Build (and install/launch) the Android app only
  --linux               Build the Linux module/tools only
  --all                 Build both (default)

Options:
  --test                Run Android unit tests and Linux `make test`
  --build-only          Build Android only; do not install/launch via adb
  --serial SERIAL       adb serial to use (default: ANDROID_SERIAL or the sole device)
  --connect HOST:PORT   Run `adb connect HOST:PORT` before installing
  --install-linux       Run `sudo make install` for the Linux module/tools
  -h, --help            Show this help
USAGE
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --android) DO_ANDROID=1 ;;
        --linux) DO_LINUX=1 ;;
        --all) DO_ANDROID=1; DO_LINUX=1 ;;
        --test) RUN_TESTS=1 ;;
        --build-only) BUILD_ONLY=1 ;;
        --serial)
            [[ $# -ge 2 ]] || { echo "--serial needs a value" >&2; exit 2; }
            SERIAL="$2"; shift ;;
        --connect)
            [[ $# -ge 2 ]] || { echo "--connect needs HOST:PORT" >&2; exit 2; }
            CONNECT="$2"; shift ;;
        --install-linux) INSTALL_LINUX=1 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
    shift
done

if [[ $DO_ANDROID -eq 0 && $DO_LINUX -eq 0 ]]; then
    DO_ANDROID=1
    DO_LINUX=1
fi

setup_android_env() {
    if [[ -z "${ANDROID_HOME:-}" && -z "${ANDROID_SDK_ROOT:-}" ]]; then
        for d in "$HOME/Android/Sdk" "$HOME/Library/Android/sdk"; do
            if [[ -d "$d" ]]; then export ANDROID_HOME="$d"; break; fi
        done
    fi
    if [[ -z "${JAVA_HOME:-}" ]]; then
        for d in /opt/android-studio/jbr /opt/android-studio/jre \
                 "$HOME/Android/Android Studio/jbr"; do
            if [[ -x "$d/bin/java" ]]; then export JAVA_HOME="$d"; break; fi
        done
    fi
    if [[ -z "${ANDROID_HOME:-}" && -z "${ANDROID_SDK_ROOT:-}" && ! -f "$ROOT/android/local.properties" ]]; then
        echo "warning: ANDROID_HOME is not set and android/local.properties is missing" >&2
        echo "         set ANDROID_HOME or create android/local.properties with sdk.dir=..." >&2
    fi
}

if [[ $DO_ANDROID -eq 1 ]]; then
    setup_android_env
    echo "==> Building Android debug APK"
    tasks=(assembleDebug)
    if [[ $RUN_TESTS -eq 1 ]]; then tasks+=(testDebugUnitTest); fi
    (cd "$ROOT/android" && ./gradlew --console=plain "${tasks[@]}")
    mkdir -p "$ROOT/dist"
    APK_SRC="$ROOT/android/app/build/outputs/apk/debug/app-debug.apk"
    APK_DIST="$ROOT/dist/DeskKnock-debug.apk"
    cp "$APK_SRC" "$APK_DIST"
    echo "APK: $APK_DIST"

    if [[ $BUILD_ONLY -eq 0 ]]; then
        if [[ -n "$CONNECT" ]]; then
            echo "==> Connecting adb to $CONNECT"
            adb connect "$CONNECT" >/dev/null 2>&1 || true
            sleep 1
        fi
        mapfile -t devices < <(adb devices 2>/dev/null | awk 'NR>1 && $2=="device"{print $1}')
        if [[ -z "$SERIAL" ]]; then
            if [[ ${#devices[@]} -eq 0 ]]; then
                echo "==> No adb device connected; skipping install/launch (APK is ready)."
                echo "    Connect the phone (or use --connect HOST:PORT / --serial SERIAL)."
            elif [[ ${#devices[@]} -gt 1 ]]; then
                echo "Multiple adb devices detected:" >&2
                printf '  %s\n' "${devices[@]}" >&2
                echo "Re-run with --serial SERIAL to choose one." >&2
                exit 1
            else
                SERIAL="${devices[0]}"
            fi
        fi
        if [[ -n "$SERIAL" ]]; then
            echo "==> Installing on $SERIAL"
            adb -s "$SERIAL" install -r "$APK_SRC"
            adb -s "$SERIAL" shell pm grant dev.deskknock.app android.permission.POST_NOTIFICATIONS >/dev/null 2>&1 || true
            adb -s "$SERIAL" shell am start -n dev.deskknock.app/.MainActivity >/dev/null
            echo "==> Launched DeskKnock. Tap START in the app if the listener is not running."
        fi
    fi
fi

if [[ $DO_LINUX -eq 1 ]]; then
    jobs="$(nproc 2>/dev/null || echo 2)"
    echo "==> Building Linux module and tools"
    make -C "$ROOT" -j"$jobs"
    if [[ $RUN_TESTS -eq 1 ]]; then
        echo "==> Running Linux tests"
        make -C "$ROOT" test
    fi
    if [[ $INSTALL_LINUX -eq 1 ]]; then
        echo "==> Installing Linux module/tools (sudo)"
        (cd "$ROOT" && sudo make install)
    fi
fi
