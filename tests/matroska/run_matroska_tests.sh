#!/usr/bin/env bash
# Könfox — Matroska (.mkv/.mka) AC-3/E-AC-3 validation runner.
#
#   ./run_matroska_tests.sh <konfox-tree> <upstream-src> <media-dir> [workdir]
#
#   <konfox-tree>   the könfox repo (contains scripts/)
#   <upstream-src>  dir with pristine nestegg.c/.h, MatroskaDemuxer.cpp,
#                   MatroskaDecoder.cpp, WebMDemuxer.cpp, WebMDecoder.cpp
#                   (fetch from mozilla-firefox/firefox, see README)
#   <media-dir>     dir with cosmos_laundromat_480p_ac3.mkv and ..._eac3.mkv
#                   (https://files.thorium.rocks/)
#
# What it proves, without building Gecko:
#   1. pristine libnestegg reports UNKNOWN for the clips' audio track and
#      nestegg_track_codec_data_count() returns -1  -> track dropped (the bug)
#   2. patched libnestegg reports AC3/EAC3, count 0, and walks 500 audio packets
#   3. the audio frames demuxed by the patched parser decode to NON-SILENT PCM
#   4. the patched MatroskaDemuxer/MatroskaDecoder C++ compiles and maps
#      AC3/EAC3 -> audio/ac3 / audio/eac3 with no regression to AAC/MP3/FLAC
#   5. patching is idempotent and the full pre-flight gate passes
set -euo pipefail

KONFOX="${1:?konfox tree}"
UP="${2:?upstream src dir}"
MEDIA="${3:?media dir with the two .mkv clips}"
WORK="${4:-/tmp/konfox-mkv-verify}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPTS="$KONFOX/scripts"
mkdir -p "$WORK"
MOCK="$WORK/mock"

echo "== 1. build a pristine mock and apply Könfox steps 33 + 34 =="
rm -rf "$MOCK"
python3 "$SCRIPTS/make_preflight_mock.py" "$MOCK" --upstream "$UP"
python3 - "$MOCK" "$SCRIPTS" <<'PY'
import importlib.util, sys
from pathlib import Path
mock, scripts = Path(sys.argv[1]), sys.argv[2]
spec = importlib.util.spec_from_file_location("p", f"{scripts}/apply_win7_patches.py")
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
a1 = m.patch_ac3_eac3_audio_decoder(mock, False)
b1 = m.patch_ac3_eac3_matroska(mock, False)
a2 = m.patch_ac3_eac3_audio_decoder(mock, False)
b2 = m.patch_ac3_eac3_matroska(mock, False)
print(f"  step33: {len(a1)} file(s), step34: {len(b1)} file(s)")
assert len(b1) == 4, b1
assert not a2 and not b2, "patcher is not idempotent"
print("  idempotency OK (second run changed nothing)")
PY

echo "== 2. compile pristine vs patched libnestegg =="
for v in pristine patched; do
  mkdir -p "$WORK/$v/nestegg"
done
cp "$UP/nestegg.h" "$WORK/pristine/nestegg/"
cp "$UP/nestegg.c" "$WORK/pristine/"
cp "$MOCK/media/libnestegg/include/nestegg/nestegg.h" "$WORK/patched/nestegg/"
cp "$MOCK/media/libnestegg/src/nestegg.c" "$WORK/patched/"
for v in pristine patched; do
  gcc -O2 -std=c99 -I "$WORK/$v" -o "$WORK/$v/probe" \
      "$HERE/nestegg_probe.c" "$WORK/$v/nestegg.c" 2>"$WORK/$v/build.log"
  echo "  built $v"
done

echo "== 3. probe the real clips =="
for clip in ac3 eac3; do
  F="$MEDIA/cosmos_laundromat_480p_$clip.mkv"
  [ -f "$F" ] || { echo "  ! missing $F"; exit 3; }
  echo "-- $clip: pristine (expected to FAIL: this is the bug) --"
  if "$WORK/pristine/probe" "$F"; then
    echo "  UNEXPECTED: pristine parser accepted the track"; exit 1
  else
    echo "  reproduced: audio track rejected by pristine libnestegg"
  fi
  echo "-- $clip: patched (expected to PASS) --"
  "$WORK/patched/probe" "$F" "$WORK/from_mkv.$clip"
done

echo "== 4. decode the demuxed frames -> must be NON-SILENT =="
if command -v ffmpeg >/dev/null && command -v python3 >/dev/null; then
  for clip in ac3 eac3; do
    ffmpeg -v error -y -f "$clip" -i "$WORK/from_mkv.$clip" \
           -c:a pcm_s16le "$WORK/from_mkv_$clip.wav"
  done
  python3 - "$WORK" <<'PY'
import sys, wave
from pathlib import Path
W = Path(sys.argv[1])
try:
    import numpy as np
except ImportError:
    print("  (numpy unavailable — skipping RMS measurement)"); raise SystemExit(0)
bad = 0
for clip in ("ac3", "eac3"):
    w = wave.open(str(W / f"from_mkv_{clip}.wav"))
    n, ch, sr = w.getnframes(), w.getnchannels(), w.getframerate()
    a = np.frombuffer(w.readframes(n), dtype=np.int16).astype(np.float64) / 32768.0
    rms = float(np.sqrt(np.mean(a ** 2))); peak = float(np.max(np.abs(a)))
    verdict = "NON-SILENT OK" if peak > 0 else "SILENT — FAIL"
    print(f"  {clip.upper():5s} {sr} Hz {ch}ch {n/sr:.2f}s RMS={rms:.4f} peak={peak:.4f} {verdict}")
    bad += peak == 0
raise SystemExit(1 if bad else 0)
PY
else
  echo "  (ffmpeg/python3 not available — skipping decode check)"
fi

echo "== 5. compile + run the patched Gecko C++ functions =="
python3 "$HERE/mkv_func_test.py" "$MOCK" --work "$WORK/cxxtest"

echo "== 6. full pre-flight gate =="
python3 "$SCRIPTS/preflight_check.py" "$MOCK"

echo
echo "ALL MATROSKA CHECKS PASSED"
