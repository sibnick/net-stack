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
  unsigned char ip[4] = {0}, gw[4] = {0};
  long port = 0;
  int i, rc;
  int ip_set = 0, gw_set = 0;

  /* Explicit boot words only: with no cmdline (GRUB multiboot on
   * EC2), the compiled-in ServeEc2 defaults stand. QEMU -append
   * "ip=a.b.c.d gw=a.b.c.d" overrides the slirp default so the
   * guest can run on the bridge/tap datapath. [Ticket a7cd39829e]
   * "port=N" moves the listener off 80 for harness shapes where the
   * load client reaches another port. [Ticket d4657a8731] */
  for (i = 1; i < argc; i++) {
    if (!strncmp(argv[i], "ip=", 3)) {
      if (parse_dotted(argv[i] + 3, ip))
        printf("NETKRAFT WARN bad ip arg\n");
      else
        ip_set = 1;
    } else if (!strncmp(argv[i], "gw=", 3)) {
      if (parse_dotted(argv[i] + 3, gw))
        printf("NETKRAFT WARN bad gw arg\n");
      else
        gw_set = 1;
    } else if (!strncmp(argv[i], "port=", 5)) {
      port = strtol(argv[i] + 5, NULL, 10);
      if (port <= 0 || port > 65535) {
        printf("NETKRAFT WARN bad port arg\n");
        port = 0;
      }
    }
  }
  if (ip_set && gw_set)
    netkraft_guest_set_ip(ip, gw);
  if (port)
    netkraft_guest_set_port((unsigned short)port);
  printf("NETKRAFT ARGS ip=%d.%d.%d.%d gw=%d.%d.%d.%d port=%ld argc=%d\n",
         ip_set ? ip[0] : -1, ip_set ? ip[1] : -1, ip_set ? ip[2] : -1,
         ip_set ? ip[3] : -1, gw_set ? gw[0] : -1, gw_set ? gw[1] : -1,
         gw_set ? gw[2] : -1, gw_set ? gw[3] : -1, port, argc);

  rc = netkraft_guest_init();

  if (rc) {
    printf("NETKRAFT FAIL init %d\n", rc);
    return 1;
  }
  printf("NETKRAFT READY\n");
  printf("NETKRAFT HTTP READY\n");
  for (;;) {
    rc = netkraft_guest_poll();
    if (rc) {
      printf("NETKRAFT FAIL poll %d\n", rc);
      return 1;
    }
  }
}