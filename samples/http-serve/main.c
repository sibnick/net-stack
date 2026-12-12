#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int netkraft_guest_init(void);
extern int netkraft_guest_poll(void);
extern void netkraft_guest_set_ip(const unsigned char *ip,
                                  const unsigned char *gw);
extern void netkraft_guest_set_port(unsigned short port);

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
  unsigned short port = 80;
  int i, rc;

  /* -append "ip=a.b.c.d gw=a.b.c.d" overrides the slirp default
   * so the guest can run on the bridge/tap datapath.
   * [Ticket a7cd39829e]
   * "port=N" moves the listener off 80 for the EC2 harness shape
   * where the load client reaches port 8080. [Ticket d4657a8731] */
  for (i = 1; i < argc; i++) {
    if (!strncmp(argv[i], "ip=", 3)) {
      if (parse_dotted(argv[i] + 3, ip))
        printf("NETKRAFT WARN bad ip arg\n");
    } else if (!strncmp(argv[i], "gw=", 3)) {
      if (parse_dotted(argv[i] + 3, gw))
        printf("NETKRAFT WARN bad gw arg\n");
    } else if (!strncmp(argv[i], "port=", 5)) {
      long v = strtol(argv[i] + 5, NULL, 10);
      if (v <= 0 || v > 65535)
        printf("NETKRAFT WARN bad port arg\n");
      else
        port = (unsigned short)v;
    }
  }
  netkraft_guest_set_ip(ip, gw);
  netkraft_guest_set_port(port);
  printf("NETKRAFT ARGS ip=%u.%u.%u.%u gw=%u.%u.%u.%u port=%u argc=%d\n", ip[0],
         ip[1], ip[2], ip[3], gw[0], gw[1], gw[2], gw[3], port, argc);

  rc = netkraft_guest_init();

  if (rc) {
    printf("NETKRAFT FAIL init %d\n", rc);
    return 1;
  }
  printf("NETKRAFT READY\n");
  printf("NETKRAFT HTTP READY :%u\n", port);
  for (;;) {
    rc = netkraft_guest_poll();
    if (rc) {
      printf("NETKRAFT FAIL poll %d\n", rc);
      return 1;
    }
  }
}