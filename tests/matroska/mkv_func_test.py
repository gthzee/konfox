#!/usr/bin/env python3
"""Compile the *actual patched* MatroskaDemuxer::SetContainerAudioCodecInfo and
MatroskaDecoder audio codec-string branch against lightweight stubs, then run
them. Proves the edited C++ is syntactically valid and behaves correctly."""
import argparse
import subprocess
import sys
from pathlib import Path

ap = argparse.ArgumentParser(description=__doc__)
ap.add_argument("mock", type=Path, help="patched Firefox checkout / mock")
ap.add_argument("--work", type=Path, default=Path("/tmp/konfox-mkv-cxxtest"))
_a = ap.parse_args()
M = _a.mock
OUT = _a.work
OUT.mkdir(parents=True, exist_ok=True)


def extract_function(text, signature):
    i = text.find(signature)
    assert i >= 0, signature
    j = text.find('{', i)
    depth = 0
    k = j
    while k < len(text):
        if text[k] == '{':
            depth += 1
        elif text[k] == '}':
            depth -= 1
            if depth == 0:
                return text[i:k + 1]
        k += 1
    raise AssertionError('unbalanced')


md = (M / 'dom/media/webm/MatroskaDemuxer.cpp').read_text()
fn = extract_function(md, 'nsresult MatroskaDemuxer::SetContainerAudioCodecInfo(')
fn = fn.replace('MatroskaDemuxer::SetContainerAudioCodecInfo', 'MatroskaDemuxer::SetContainerAudioCodecInfo', 1)

mdec = (M / 'dom/media/webm/MatroskaDecoder.cpp').read_text()
# take the audio codec-string section of GetTracksInfo verbatim
start = mdec.find('    // Audio codecs')
end = mdec.find('    // Video codecs')
assert start >= 0 and end > start
audio_branch = mdec[start:end]

STUBS = r'''
#include <string>
#include <cmath>
#include <cstdint>
#include <variant>
#include <vector>
#include <memory>
#include <cstdio>
#include <cstring>
#include "nestegg/nestegg.h"

typedef int nsresult;
#define NS_OK 0
#define NS_ERROR_FAILURE -1

struct AacCodecSpecificData { uint32_t mEncoderDelayFrames = 0; };
struct Mp3CodecSpecificData { uint32_t mEncoderDelayFrames = 0; };
struct FlacCodecSpecificData {};
struct VorbisCodecSpecificData {};
struct OpusCodecSpecificData { int64_t mContainerCodecDelayFrames = 0; };
using AudioCodecSpecificVariant =
    std::variant<std::monostate, AacCodecSpecificData, Mp3CodecSpecificData,
                 FlacCodecSpecificData, VorbisCodecSpecificData,
                 OpusCodecSpecificData>;

struct AudioInfoStub {
  std::string mMimeType;
  uint32_t mBitDepth = 0;
  AudioCodecSpecificVariant mCodecSpecificConfig;
};
struct InfoStub { AudioInfoStub mAudio; };

#define MKV_DEBUG(...) do {} while (0)
static void ReportCodecUsage(int) {}

struct WebMDemuxer {
  // Upstream WebMDemuxer accepts only Vorbis/Opus; everything else errors.
  nsresult SetContainerAudioCodecInfo(nestegg*, const nestegg_audio_params&) {
    return NS_ERROR_FAILURE;
  }
};
struct MatroskaDemuxer : WebMDemuxer {
  int mAudioCodec = 0;
  InfoStub mInfo;
  nsresult SetContainerAudioCodecInfo(nestegg* aContext,
                                      const nestegg_audio_params& aParams);
};

__FN__

// ---- MatroskaDecoder::GetTracksInfo audio branch ----
struct CodecStr {
  std::string s;
  bool EqualsLiteral(const char* lit) const { return s == lit; }
  bool LowerCaseEqualsLiteral(const char* lit) const {
    std::string low = s;
    for (auto& c : low) c = (char)tolower((unsigned char)c);
    return low == lit;
  }
};
static bool IsAACCodecString(const CodecStr& c) {
  return c.LowerCaseEqualsLiteral("mp4a.40.2");
}
struct TrackInfoStub { std::string mime; };
struct Tracks {
  std::vector<std::unique_ptr<TrackInfoStub>> v;
  void AppendElement(std::unique_ptr<TrackInfoStub> t) { v.push_back(std::move(t)); }
};
static std::unique_ptr<TrackInfoStub>
CreateTrackInfoWithMIMETypeAndContainerTypeExtraParameters(
    const std::string& mime, int) {
  auto t = std::make_unique<TrackInfoStub>();
  t->mime = mime;
  return t;
}
// "_ns" suffix shim so the verbatim Gecko literals compile unchanged
static std::string operator""_ns(const char* s, size_t n) { return std::string(s, n); }

static std::vector<std::string> AudioCodecStringsToMimes(
    const std::vector<std::string>& in) {
  Tracks tracks;
  int aType = 0;
  for (const auto& raw : in) {
    CodecStr codec{raw};
__AUDIO_BRANCH__
    // (video branches omitted: audio-only test)
    break;
  }
  std::vector<std::string> out;
  for (auto& t : tracks.v) out.push_back(t->mime);
  return out;
}

static int failures = 0;
static void expect_mime(int codec, const char* want) {
  MatroskaDemuxer d;
  d.mAudioCodec = codec;
  nestegg_audio_params p{};
  p.rate = 48000; p.channels = 2; p.depth = 16; p.codec_delay = 0;
  nsresult rv = d.SetContainerAudioCodecInfo(nullptr, p);
  bool good = (rv == NS_OK) && d.mInfo.mAudio.mMimeType == want;
  printf("  demuxer codec=%-3d -> rv=%d mime='%s' (want '%s') %s\n", codec, rv,
         d.mInfo.mAudio.mMimeType.c_str(), want, good ? "OK" : "FAIL");
  if (!good) failures++;
}
static void expect_str(const char* in, const char* want) {
  auto got = AudioCodecStringsToMimes({in});
  bool good = got.size() == 1 && got[0] == want;
  printf("  codec string '%s' -> '%s' (want '%s') %s\n", in,
         got.empty() ? "<none>" : got[0].c_str(), want, good ? "OK" : "FAIL");
  if (!good) failures++;
}
int main() {
  puts("MatroskaDemuxer::SetContainerAudioCodecInfo (patched, verbatim):");
  expect_mime(NESTEGG_CODEC_AC3, "audio/ac3");
  expect_mime(NESTEGG_CODEC_EAC3, "audio/eac3");
  expect_mime(NESTEGG_CODEC_AAC, "audio/mp4a-latm");
  expect_mime(NESTEGG_CODEC_MP3, "audio/mpeg");
  expect_mime(NESTEGG_CODEC_FLAC, "audio/flac");
  puts("MatroskaDecoder::GetTracksInfo audio codec strings (patched, verbatim):");
  expect_str("ac-3", "audio/ac3");
  expect_str("ec-3", "audio/eac3");
  expect_str("AC-3", "audio/ac3");
  expect_str("eac3", "audio/eac3");
  expect_str("mp4a.40.2", "audio/mp4a-latm");
  expect_str("opus", "audio/opus");
  expect_str("flac", "audio/flac");
  printf(failures ? "\nFAIL: %d assertion(s)\n" : "\nALL PASS (%d failures)\n", failures);
  return failures ? 1 : 0;
}
'''

src = STUBS.replace('__FN__', fn).replace('__AUDIO_BRANCH__', audio_branch)
(OUT / 'test.cpp').write_text(src)
inc = M / 'media/libnestegg/include'
r = subprocess.run(['g++', '-std=c++17', '-Wall', '-Wextra', '-Wno-unused-parameter',
                    '-Wno-unused-variable', '-I', str(inc),
                    str(OUT / 'test.cpp'), '-o', str(OUT / 'test')],
                   capture_output=True, text=True)
print(r.stdout + r.stderr)
if r.returncode != 0:
    print("COMPILE FAILED")
    sys.exit(1)
print("compile OK — running\n" + "=" * 60)
sys.exit(subprocess.run([str(OUT / 'test')]).returncode)
