/* Nginx-on-NetKraft sample entry point [Ticket b5073feecb].
 *
 * The NetKraft auto-runtime constructor brings up the stack and registers
 * shard 0's inline epoll drain hook before main() starts. main() hands
 * control directly to nginx_main() from lib-nginx.
 */
#include <uk/config.h>

#include <stdio.h>

extern int nginx_main(int argc, char *argv[]);

int main(int argc, char *argv[])
{
	char *nk_argv[] = {
		"nginx",
		"-p", "/nginx",
		"-c", "/nginx/conf/nginx.conf",
	};
	(void)argc;
	(void)argv;

	printf("GATE_NETKRAFT_BOOT_PASS\n");
	printf("netkraft-nginx: starting nginx over the NetKraft stack\n");
	return nginx_main(sizeof(nk_argv) / sizeof(nk_argv[0]), nk_argv);
}
