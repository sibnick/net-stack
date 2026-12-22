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

/* The paging TLB fence hooks are gone: ukschedcoop in the pinned core
 * guards every uk_paging_tlb_* call behind CONFIG_LIBUKPAGING, so a
 * no-paging build needs no stubs [Ticket 4ccaf9abc8]. */

int main(int argc, char *argv[]) {
  if (netkraft_nginx_init() != 0)
    errx(1, "netkraft init failed");
  printf("GATE_NETKRAFT_BOOT_PASS\n");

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