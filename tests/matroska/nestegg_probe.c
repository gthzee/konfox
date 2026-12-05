/* Könfox validation harness: does libnestegg recognise the audio track of the
 * real thorium.rocks test clips, and can we walk its packets?
 * Links against either pristine or patched nestegg.c. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nestegg/nestegg.h"

static int64_t io_read(void *buf, size_t len, void *ud) {
  size_t got = fread(buf, 1, len, (FILE *)ud);
  if (got == 0) return feof((FILE *)ud) ? 0 : -1;
  return (int64_t)got;
}
static int io_seek(int64_t off, int whence, void *ud) {
  return fseek((FILE *)ud, (long)off, whence);
}
static int64_t io_tell(void *ud) { return ftell((FILE *)ud); }
static void log_cb(nestegg *ctx, unsigned sev, char const *fmt, ...) {
  (void)ctx; (void)sev; (void)fmt;
}

static const char *codec_name(int id) {
  switch (id) {
    case NESTEGG_CODEC_VP8: return "VP8";
    case NESTEGG_CODEC_VORBIS: return "VORBIS";
    case NESTEGG_CODEC_VP9: return "VP9";
    case NESTEGG_CODEC_OPUS: return "OPUS";
    case NESTEGG_CODEC_AV1: return "AV1";
    case NESTEGG_CODEC_AVC: return "AVC";
    case NESTEGG_CODEC_HEVC: return "HEVC";
    case NESTEGG_CODEC_AAC: return "AAC";
    case NESTEGG_CODEC_FLAC: return "FLAC";
    case NESTEGG_CODEC_MP3: return "MP3";
    case NESTEGG_CODEC_PCM: return "PCM";
#ifdef NESTEGG_CODEC_AC3
    case NESTEGG_CODEC_AC3: return "AC3";
    case NESTEGG_CODEC_EAC3: return "EAC3";
#endif
    default: return "UNKNOWN";
  }
}

int main(int argc, char **argv) {
  if (argc < 2) { fprintf(stderr, "usage: %s file.mkv\n", argv[0]); return 2; }
  FILE *f = fopen(argv[1], "rb");
  if (!f) { perror("open"); return 2; }
  nestegg_io io = { io_read, io_seek, io_tell, f };
  nestegg *ctx = NULL;
  if (nestegg_init(&ctx, io, log_cb, -1) != 0) {
    fprintf(stderr, "nestegg_init FAILED\n"); fclose(f); return 1;
  }
  unsigned ntracks = 0;
  nestegg_track_count(ctx, &ntracks);
  printf("tracks=%u\n", ntracks);

  int audio_track = -1, audio_codec = -1, video_codec = -1;
  for (unsigned t = 0; t < ntracks; t++) {
    int type = nestegg_track_type(ctx, t);
    int cid = nestegg_track_codec_id(ctx, t);
    printf("  track %u: type=%s codec=%s(%d)\n", t,
           type == NESTEGG_TRACK_VIDEO ? "video" :
           type == NESTEGG_TRACK_AUDIO ? "audio" : "other",
           codec_name(cid), cid);
    if (type == NESTEGG_TRACK_AUDIO) {
      nestegg_audio_params p;
      if (nestegg_track_audio_params(ctx, t, &p) == 0)
        printf("    rate=%.0f channels=%u depth=%u\n", p.rate, p.channels, p.depth);
      unsigned npriv = 12345;
      int rc = nestegg_track_codec_data_count(ctx, t, &npriv);
      printf("    codec_data_count rc=%d count=%u\n", rc, npriv);
      if (rc != 0) { fprintf(stderr, "FAIL: codec_data_count rejected track\n"); return 1; }
      audio_track = (int)t; audio_codec = cid;
    } else if (type == NESTEGG_TRACK_VIDEO) {
      video_codec = cid;
    }
  }
  if (audio_track < 0) { fprintf(stderr, "FAIL: no audio track\n"); return 1; }

  /* Walk packets and count audio frames + bytes, proving the track is usable. */
  long apkt = 0, abytes = 0, vpkt = 0;
  nestegg_packet *pkt = NULL;
  while (nestegg_read_packet(ctx, &pkt) > 0 && pkt) {
    unsigned track = 0;
    nestegg_packet_track(pkt, &track);
    unsigned count = 0;
    nestegg_packet_count(pkt, &count);
    if ((int)track == audio_track) {
      apkt++;
      for (unsigned i = 0; i < count; i++) {
        unsigned char *d = NULL; size_t l = 0;
        nestegg_packet_data(pkt, i, &d, &l);
        abytes += (long)l;
      }
    } else vpkt++;
    nestegg_free_packet(pkt);
    pkt = NULL;
    if (apkt >= 500) break;  /* 500 audio frames is plenty of proof */
  }
  if (argc > 2) {
    /* Re-walk from the start and dump the audio elementary stream. */
    FILE *out = fopen(argv[2], "wb");
    if (!out) { perror("out"); return 2; }
    fseek(f, 0, SEEK_SET);
    nestegg_read_reset(ctx);
    nestegg_packet *p2 = NULL;
    long n = 0;
    while (nestegg_read_packet(ctx, &p2) > 0 && p2) {
      unsigned tr = 0; nestegg_packet_track(p2, &tr);
      if ((int)tr == audio_track) {
        unsigned c = 0; nestegg_packet_count(p2, &c);
        for (unsigned i = 0; i < c; i++) {
          unsigned char *d = NULL; size_t l = 0;
          nestegg_packet_data(p2, i, &d, &l);
          fwrite(d, 1, l, out);
        }
        n++;
      }
      nestegg_free_packet(p2); p2 = NULL;
      if (n >= 500) break;
    }
    fclose(out);
    printf("DUMPED %ld audio frames to %s\n", n, argv[2]);
  }
  printf("RESULT video=%s audio=%s audio_packets=%ld audio_bytes=%ld video_packets=%ld\n",
         codec_name(video_codec), codec_name(audio_codec), apkt, abytes, vpkt);
  nestegg_destroy(ctx);
  fclose(f);
  if (apkt == 0 || abytes == 0) { fprintf(stderr, "FAIL: no audio packets\n"); return 1; }
  return 0;
}
