/* Nginx-on-NetKraft sample entry point.
 *
 * main() brings up the NetKraft stack, then hands control to
 * nginx_main() from the libnginx port. No pump thread runs: the nginx
 * event loop drains the stack itself inside epoll_wait through the
 * caller-inline poll hook [Ticket aee47b1377]. netkraft_nginx_init()
 * registers the drain round, and the patched posix-poll epoll calls
 * it whenever a wait round finds no ready events. One thread moves
 * the stack, so no yields or sleeps ping-pong between a pump and the
 * event loop. */
#include <uk/config.h>

#include <err.h>
#include <stdio.h>

extern int netkraft_nginx_init(void);
extern int nginx_main(int argc, char *argv[]);

/* This Unikraft tree (exp-ship fork) has ukschedcoop calling the
 * paging TLB fence hooks [Ticket 8921c68fee], but the sample runs
 * without paging and with one CPU. Nothing can invalidate another
 * CPU's mappings, so acknowledging an invalidation is a no-op.
 * libukpaging itself is not built here: on this fork its debug
 * tripwire code does not compile with any kconfig combination. */
void uk_paging_tlb_self_fence(void) {}

void uk_paging_tlb_halted_set(int halted) { (void)halted; }

int main(int argc, char *argv[]) {
  if (netkraft_nginx_init() != 0)
    errx(1, "netkraft init failed");

  /* Fixed argv: single process, conf and prefix inside the initrd
   * root. nginx.conf already sets daemon off and master_process
   * off, so nginx_main runs the worker loop in this thread. */
  char *nk_argv[] = {
      "nginx", "-p", "/nginx", "-c", "/nginx/conf/nginx.conf",
  };
  (void)argc;

  printf("netkraft-nginx: starting nginx over the NetKraft stack\n");
  return nginx_main(sizeof(nk_argv) / sizeof(nk_argv[0]), nk_argv);
}