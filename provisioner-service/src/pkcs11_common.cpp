#include "pkcs11_common.h"

#include "keywrap.h"

#include <openssl/crypto.h>

#include <linux/keyctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

namespace provisioner {
    namespace pkcs11 {

        namespace {

            constexpr const char* SESSION_KEY_TYPE = "user";
            constexpr const char* SESSION_KEY_DESC = "rpi-sb-provisioner:pkcs11-pin";

            // From keyutils.h, which only libkeyutils-dev ships.
            constexpr unsigned long KEY_POS_ALL = 0x3f000000;
            constexpr unsigned long KEY_USR_VIEW = 0x00010000;

            // A systemd service gets a private session keyring, from which the
            // user keyring is not reachable, so its keys are not possessed and
            // only possessor rights are granted. Linking it in, as pam_keyinit
            // does, makes them possessed.
            long findSessionKey() {
                syscall(SYS_keyctl, KEYCTL_LINK, KEY_SPEC_USER_KEYRING, KEY_SPEC_SESSION_KEYRING);
                return syscall(SYS_keyctl, KEYCTL_SEARCH, KEY_SPEC_USER_KEYRING,
                               SESSION_KEY_TYPE, SESSION_KEY_DESC, 0);
            }

            // The payload is "<expiresAt>\n<pin>".
            bool readSessionPayload(std::string& out) {
                const long id = findSessionKey();
                if (id < 0) return false;
                const long size = syscall(SYS_keyctl, KEYCTL_READ, id, nullptr, 0);
                if (size <= 0) return false;
                std::vector<char> buf(static_cast<size_t>(size));
                const long got = syscall(SYS_keyctl, KEYCTL_READ, id, buf.data(), buf.size());
                const bool ok = got > 0 && got <= size;
                if (ok) out.assign(buf.data(), static_cast<size_t>(got));
                OPENSSL_cleanse(buf.data(), buf.size());
                return ok;
            }

            std::string readSessionPin() {
                std::string payload;
                if (!readSessionPayload(payload)) return {};
                const auto nl = payload.find('\n');
                std::string pin = nl == std::string::npos ? std::string() : payload.substr(nl + 1);
                OPENSSL_cleanse(&payload[0], payload.size());
                return pin;
            }

        } // namespace

        bool unlockSession(const std::string& pin, unsigned ttlSeconds) {
            if (pin.empty() || ttlSeconds > MAX_SESSION_SECONDS) return false;
            lockSession();

            const long long expiresAt =
                ttlSeconds ? static_cast<long long>(std::time(nullptr)) + ttlSeconds : 0;
            std::string payload = std::to_string(expiresAt) + "\n" + pin;
            const long id = syscall(SYS_add_key, SESSION_KEY_TYPE, SESSION_KEY_DESC,
                                    payload.data(), payload.size(), KEY_SPEC_USER_KEYRING);
            OPENSSL_cleanse(&payload[0], payload.size());
            if (id < 0) return false;

            if (syscall(SYS_keyctl, KEYCTL_SETPERM, id, KEY_POS_ALL | KEY_USR_VIEW) != 0
                || (ttlSeconds && syscall(SYS_keyctl, KEYCTL_SET_TIMEOUT, id, ttlSeconds) != 0)) {
                syscall(SYS_keyctl, KEYCTL_INVALIDATE, id);
                return false;
            }
            return true;
        }

        bool lockSession() {
            // Bounded, in case a key the kernel has not yet collected is found
            // again after being invalidated.
            for (int i = 0; i < 4; ++i) {
                const long id = findSessionKey();
                if (id < 0) return errno == ENOKEY || errno == EKEYEXPIRED
                                   || errno == EKEYREVOKED;
                if (syscall(SYS_keyctl, KEYCTL_INVALIDATE, id) != 0) return false;
            }
            return false;
        }

        SessionInfo sessionInfo() {
            SessionInfo info;
            std::string payload;
            if (!readSessionPayload(payload)) return info;
            info.unlocked = true;
            info.expiresAt = std::atoll(payload.c_str());
            OPENSSL_cleanse(&payload[0], payload.size());
            return info;
        }

        std::string readStoredPin(PinStatus* status) {
            auto set = [status](PinStatus s) { if (status) *status = s; };

            if (std::string pin = readSessionPin(); !pin.empty()) {
                set(PinStatus::Session);
                return pin;
            }
            if (!std::filesystem::exists(PIN_FILE)) {
                set(PinStatus::NotConfigured);
                return {};
            }
            std::ifstream pinFile(PIN_FILE, std::ios::binary);
            if (!pinFile.is_open()) {
                set(PinStatus::ReadError);
                return {};
            }
            std::string raw((std::istreambuf_iterator<char>(pinFile)),
                            std::istreambuf_iterator<char>());

            // PINs are stored device-wrapped at rest (see savePkcs11Pin). A blob
            // without the wrap magic is a legacy plaintext PIN from before
            // wrapping existed: read it as-is so the install keeps working; it is
            // re-wrapped the next time the PIN is saved.
            std::string pin;
            if (keywrap::isWrapped(raw)) {
                if (!keywrap::unwrap(raw, pin)) {
                    set(PinStatus::UnwrapFailed);
                    return {};
                }
                set(PinStatus::Ok);
            } else {
                pin = raw;
                set(PinStatus::LegacyPlaintext);
            }

            // The PIN is stored without a trailing newline, but strip any stray
            // trailing whitespace defensively.
            while (!pin.empty() && (pin.back() == '\n' || pin.back() == '\r')) {
                pin.pop_back();
            }
            return pin;
        }

        int pinPasswordCallback(char* buf, int size, int /*rwflag*/, void* u) {
            const auto* pin = static_cast<const std::string*>(u);
            if (!pin || pin->empty() || size <= 0) {
                return 0;
            }
            int len = static_cast<int>(std::min(pin->size(), static_cast<size_t>(size)));
            std::memcpy(buf, pin->data(), static_cast<size_t>(len));
            return len;
        }

        bool Context::load() {
            libctx = OSSL_LIB_CTX_new();
            if (!libctx) {
                return false;
            }
            defProv = OSSL_PROVIDER_load(libctx, "default");
            p11Prov = OSSL_PROVIDER_load(libctx, "pkcs11");
            return p11Prov != nullptr;
        }

        Context::~Context() {
            // Providers must be unloaded before the context is freed; any
            // EVP_PKEY obtained from the context must already have been freed by
            // the caller before this runs.
            if (p11Prov) {
                OSSL_PROVIDER_unload(p11Prov);
            }
            if (defProv) {
                OSSL_PROVIDER_unload(defProv);
            }
            if (libctx) {
                OSSL_LIB_CTX_free(libctx);
            }
        }

    } // namespace pkcs11
} // namespace provisioner
