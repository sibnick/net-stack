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
#include <stdio.h>
#include <unistd.h>

extern int netkraft_nginx_init(void);
extern int netkraft_nginx_poll(void);
extern int nginx_main(int argc, char *argv[]);

/* This Unikraft tree (exp-ship fork) has ukschedcoop calling the
 * paging TLB fence hooks [Ticket 8921c68fee], but the sample runs
 * without paging and with one CPU. Nothing can invalidate another
 * CPU's mappings, so acknowledging an invalidation is a no-op.
 * libukpaging itself is not built here: on this fork its debug
 * tripwire code does not compile with any kconfig combination. */
void uk_paging_tlb_self_fence(void)
{
}

void uk_paging_tlb_halted_set(int halted)
{
	(void)halted;
}

#define PUMP_INTERVAL_US 1000

static void *pump_main(void *arg __attribute__((unused)))
{
	while (1) {
		if (netkraft_nginx_poll() != 0)
			errx(1, "netkraft pump: netdev or stack error");
		usleep(PUMP_INTERVAL_US); /* Yields to the nginx loop. */
	}
	return NULL;
}

int main(int argc, char *argv[])
{
	pthread_t pump_thread;

	if (netkraft_nginx_init() != 0)
		errx(1, "netkraft init failed");

	if (pthread_create(&pump_thread, NULL, pump_main, NULL) != 0)
		err(1, "pthread_create: pump thread");

	/* Fixed argv: single process, conf and prefix inside the initrd
	 * root. nginx.conf already sets daemon off and master_process
	 * off, so nginx_main runs the worker loop in this thread. */
	char *nk_argv[] = {
		"nginx",
		"-p", "/nginx",
		"-c", "/nginx/conf/nginx.conf",
	};
	(void)argc;

	printf("netkraft-nginx: starting nginx over the NetKraft stack\n");
	return nginx_main(sizeof(nk_argv) / sizeof(nk_argv[0]), nk_argv);
}