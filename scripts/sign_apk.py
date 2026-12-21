#!/usr/bin/env python3
"""Signs a newly uploaded SHAHID app and checks the certificate of the app that phones download.

The release key lives only in this repository's GitHub secrets (never in a repository):
  SHAHID_APK_KEYSTORE           the keystore file, base64
  SHAHID_APK_KEYSTORE_PASSWORD  its password (the key's password is the same)
  SHAHID_APK_KEY_ALIAS          optional, default "shahid-demo"

1. If app/shahid-unsigned.apk was uploaded, sign it into app/shahid.apk and delete the unsigned file.
2. Always: app/shahid.apk must be signed by the certificate installed phones trust, or this fails and no update
   is published (phones would refuse it, or it would not be SHAHID).
"""
import base64
import glob
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.environ.get("SHAHID_UPDATES_ROOT") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TRUSTED = "f96963b85d2a8441fb7f365053452b4dc99232100323b393ba47479bfa7cb874"
APP = os.path.join(ROOT, "app", "shahid.apk")
UNSIGNED = os.path.join(ROOT, "app", "shahid-unsigned.apk")


def apksigner():
    if os.environ.get("APKSIGNER"):
        return os.environ["APKSIGNER"]
    home = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT") or "/usr/local/lib/android/sdk"
    tools = sorted(glob.glob(os.path.join(home, "build-tools", "*", "apksigner")),
                   key=lambda p: [int(x) if x.isdigit() else 0 for x in p.split(os.sep)[-2].replace("-", ".").split(".")])
    if not tools:
        sys.exit("apksigner not found (set ANDROID_HOME or APKSIGNER)")
    return tools[-1]


def sign():
    ks64 = os.environ.get("SHAHID_APK_KEYSTORE", "").strip()
    if not ks64 or not os.environ.get("SHAHID_APK_KEYSTORE_PASSWORD"):
        sys.exit("A new app was uploaded but the release key is missing: add the SHAHID_APK_KEYSTORE and "
                 "SHAHID_APK_KEYSTORE_PASSWORD secrets (Settings > Secrets and variables > Actions). Nothing was published.")
    fd, ks = tempfile.mkstemp(suffix=".keystore", dir=os.environ.get("RUNNER_TEMP"))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(base64.b64decode(ks64))
        os.chmod(ks, 0o600)
        out = APP + ".new"
        # Same schemes as before (v2 only, minSdk 26), so the APK is signed exactly like every earlier release.
        subprocess.run([apksigner(), "sign", "--ks", ks, "--ks-key-alias", os.environ.get("SHAHID_APK_KEY_ALIAS", "shahid-demo"),
                        "--ks-pass", "env:SHAHID_APK_KEYSTORE_PASSWORD", "--key-pass", "env:SHAHID_APK_KEYSTORE_PASSWORD",
                        "--v1-signing-enabled", "false", "--v2-signing-enabled", "true", "--v3-signing-enabled", "false",
                        "--out", out, UNSIGNED], check=True, capture_output=True)
    except subprocess.CalledProcessError:
        sys.exit("Signing failed: the SHAHID_APK_KEYSTORE secret or its password is wrong. Nothing was published.")
    finally:
        os.remove(ks)
    os.replace(out, APP)
    if os.path.exists(out + ".idsig"):
        os.remove(out + ".idsig")
    os.remove(UNSIGNED)
    print("Signed app/shahid.apk")


def check():
    r = subprocess.run([apksigner(), "verify", "--print-certs", APP], capture_output=True, text=True)
    # apksigner versions word this line differently (some list a signer per Android version), so read just the
    # digests: every one of them must be SHAHID's certificate.
    certs = sorted(set(re.findall(r"certificate SHA-256 digest:\s*([0-9a-f]{64})", r.stdout)))
    if r.returncode != 0 or certs != [TRUSTED]:
        sys.exit("app/shahid.apk is not signed by SHAHID's release certificate (%s). Phones would refuse it; "
                 "nothing was published.\n%s\n%s" % (", ".join(certs) or "unsigned", r.stdout.strip(), r.stderr.strip()))
    print("App certificate OK:", TRUSTED)


if __name__ == "__main__":
    if os.path.exists(UNSIGNED):
        sign()
    if os.path.exists(APP):
        check()
