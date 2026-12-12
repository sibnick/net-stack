#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int netkraft_guest_init(void);
extern int netkraft_guest_poll(void);
extern void netkraft_guest_set_ip(const unsigned char *ip,
                                  const unsigned char *gw);

static int parse_dotted(const char *s, unsigned char out[4]) {
  unsigned long v[4];
  int i = 0, n = 0;
  const char *p = s;

  while (n < 4) {
    char *end;

    v[n] = strtoul(p, &end, 10);
    if (end == p || v[n] > 255)
      return -1;
    n++;
    p = end;
    if (*p == '.') {
      p++;
      if (i++ > 2)
        return -1;
    } else if (*p == '\0') {
      break;
    } else {
      return -1;
    }
  }
  if (n != 4 || *p != '\0')
    return -1;
  for (i = 0; i < 4; i++)
    out[i] = (unsigned char)v[i];
  return 0;
}

int main(int argc, char *argv[]) {
  unsigned char ip[4] = {10, 0, 2, 15};
  unsigned char gw[4] = {10, 0, 2, 2};
  int i, rc;

  /* -append "ip=a.b.c.d gw=a.b.c.d" overrides the slirp default
   * so the guest can run on the bridge/tap datapath.
   * [Ticket a7cd39829e] */
  for (i = 1; i < argc; i++) {
    if (!strncmp(argv[i], "ip=", 3)) {
      if (parse_dotted(argv[i] + 3, ip))
        printf("NETKRAFT WARN bad ip arg\n");
    } else if (!strncmp(argv[i], "gw=", 3)) {
      if (parse_dotted(argv[i] + 3, gw))
        printf("NETKRAFT WARN bad gw arg\n");
    }
  }
  netkraft_guest_set_ip(ip, gw);
  printf("NETKRAFT ARGS ip=%u.%u.%u.%u gw=%u.%u.%u.%u argc=%d\n", ip[0], ip[1],
         ip[2], ip[3], gw[0], gw[1], gw[2], gw[3], argc);

  rc = netkraft_guest_init();

  if (rc) {
    printf("NETKRAFT FAIL init %d\n", rc);
    return 1;
  }
  printf("NETKRAFT READY\n");
  printf("NETKRAFT HTTP READY :80\n");
  for (;;) {
    rc = netkraft_guest_poll();
    if (rc) {
      printf("NETKRAFT FAIL poll %d\n", rc);
      return 1;
    }
  }
}