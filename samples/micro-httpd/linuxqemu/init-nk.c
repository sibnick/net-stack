/* Static init for linux-in-qemu NetKraft cells. [Ticket 940513cdd2]
 * Boots the same guest kernel as the kernel-stack cells, then hands
 * eth0 to NetKraft: /app is netkraft_host, and --dev claims the
 * interface with an AF_PACKET socket. The kernel IP stack stays
 * configured on nothing; only the device flag up matters, and
 * netkraft_host sets it itself.
 *
 * The address comes from the kernel cmdline (nk_ip, nk_mask, nk_gw),
 * written by the linux-qemu driver. No modules and no userspace
 * tools are needed: virtio_pci and virtio_net are built in.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <unistd.h>

static int cfg_val(const char *cmdline, const char *key, char *out, int cap)
{
	const char *p = cmdline;
	size_t klen = strlen(key);

	while ((p = strstr(p, key)) != NULL) {
		int n = 0;

		if ((p == cmdline || p[-1] == ' ') && p[klen] == '=') {
			p += klen + 1;
			while (p[n] != '\0' && p[n] != ' ' && n + 1 < cap) {
				out[n] = p[n];
				n++;
			}
			out[n] = '\0';
			return n > 0;
		}
		p += klen;
	}
	return 0;
}

int main(void)
{
	char cmdline[1024] = {0};
	char ip[64] = {0}, mask[64] = {0}, gw[64] = {0};
	char *argv[10];
	int argc = 0;

	if (mount("proc", "/proc", "proc", 0, NULL) != 0)
		fprintf(stderr, "init: mount proc: %s\n", strerror(errno));
	if (mount("sysfs", "/sys", "sysfs", 0, NULL) != 0)
		fprintf(stderr, "init: mount sys: %s\n", strerror(errno));

	{
		FILE *f = fopen("/proc/cmdline", "r");

		if (f != NULL) {
			if (fgets(cmdline, sizeof(cmdline), f) == NULL)
				cmdline[0] = '\0';
			fclose(f);
		}
	}

	if (!cfg_val(cmdline, "nk_ip", ip, sizeof(ip))) {
		strcpy(ip, "10.0.2.15");
	}
	if (!cfg_val(cmdline, "nk_mask", mask, sizeof(mask))) {
		strcpy(mask, "255.255.255.0");
	}

	argv[argc++] = "/app";
	argv[argc++] = "--dev";
	argv[argc++] = "eth0";
	argv[argc++] = "--ip";
	argv[argc++] = ip;
	argv[argc++] = "--netmask";
	argv[argc++] = mask;
	if (cfg_val(cmdline, "nk_gw", gw, sizeof(gw)) && gw[0] != '\0') {
		argv[argc++] = "--gw";
		argv[argc++] = gw;
	}
	argv[argc] = NULL;

	execv("/app", argv);
	fprintf(stderr, "init: exec /app: %s\n", strerror(errno));
	return 1;
}
