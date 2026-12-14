/* Nginx-on-NetKraft sample entry point.
 *
 * main() brings up the NetKraft stack, starts a cooperative pump
 * thread that drains the netdev RX ring and ticks the socket timer
 * clock, and then hands control to nginx_main() from the libnginx
 * port. The scheduler is cooperative, so the pump thread and the
 * nginx event loop share one CPU and switch only at yield points
 * (sleep, select). */
#include <uk/config.h>

#include <err.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <uk/print.h>
#include <unistd.h>

extern int netkraft_nginx_init(void);
extern int netkraft_nginx_poll(void);
extern int nginx_main(int argc, char *argv[]);

/* Worker marking for the pump, the same shape as the Spring Boot
 * sample: pprocess_cleanup() on an execve() releases the sibling
 * posix threads of a process but spares threads marked as workers.
 * nginx runs natively here, so no execve happens today; the marking
 * keeps the pump alive if the sample ever gains an exec path, and it
 * matches the Spring Boot pump. Declared weak: the symbol only exists
 * on a core with the worker patch applied (see
 * samples/spring-boot/patches/core-netkraft-worker.patch), and the
 * sample must still build on a plain pinned core. */
__attribute__((weak)) int uk_posix_pthread_set_worker(void);

/* This Unikraft tree (exp-ship fork) has ukschedcoop calling the
 * paging TLB fence hooks [Ticket 8921c68fee], but the sample runs
 * without paging and with one CPU. Nothing can invalidate another
 * CPU's mappings, so acknowledging an invalidation is a no-op.
 * libukpaging itself is not built here: on this fork its debug
 * tripwire code does not compile with any kconfig combination. */
void uk_paging_tlb_self_fence(void) {}

void uk_paging_tlb_halted_set(int halted) { (void)halted; }

#define PUMP_INTERVAL_US 100

static void *pump_main(void *arg __attribute__((unused))) {
  /* Mark as a worker before doing any stack work. See the note
   * on the weak declaration above. */
  if (&uk_posix_pthread_set_worker != NULL &&
      uk_posix_pthread_set_worker() != 0)
    warnx("netkraft pump: worker marking failed");

  while (1) {
    int rv = netkraft_nginx_poll();
    if (rv < 0) {
      /* Diagnostics on the kernel console: the app redirects stderr,
       * so the errx() message alone never reaches the serial.
       * [Ticket 78729e6f79] */
      uk_pr_err("netkraft pump: poll error rv=%d, exiting\n", rv);
      errx(1, "netkraft pump: netdev or stack error");
    }
    if (rv == 0) {
      /* Nothing moved: wait shortly, then poll
       * again. The sleep yields to nginx. */
      usleep(PUMP_INTERVAL_US);
    } else {
      /* The round did work: give nginx its turn but
       * come back immediately. A fixed sleep here
       * floors every request at the interval.
       * [Ticket c2bcedcfb0] */
      sched_yield();
    }
  }
  return NULL;
}

int main(int argc, char *argv[]) {
  pthread_t pump_thread;

  if (netkraft_nginx_init() != 0)
    errx(1, "netkraft init failed");

  if (pthread_create(&pump_thread, NULL, pump_main, NULL) != 0)
    err(1, "pthread_create: pump thread");

  /* Run the pump once now: the cooperative scheduler starts the
   * child only when this thread yields, and on a core with the
   * worker patch the pump must mark itself before any process
   * swap could release it. */
  sched_yield();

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