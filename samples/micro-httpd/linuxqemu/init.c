/* Static C init for linux-in-qemu micro-httpd cells. [Ticket b726e4f015]
 * Brings up eth0 with a static IPv4 taken from the kernel cmdline and
 * execs /app. Built with gcc -static; runs as PID 1 in a tiny
 * initramfs. virtio_pci and virtio_net are built into the guest
 * kernel, so no modules and no userspace tools are needed.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/socket.h>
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

static void set_if(int s, unsigned long req, struct ifreq *ifr,
                   const struct in_addr *addr, const char *what)
{
	if (addr != NULL) {
		ifr->ifr_addr.sa_family = AF_INET;
		memcpy(&((struct sockaddr_in *)&ifr->ifr_addr)->sin_addr, addr,
		       sizeof(*addr));
	}
	if (ioctl(s, req, ifr) < 0) {
		printf("micro-httpd-init: %s failed: %s\n", what, strerror(errno));
		fflush(stdout);
		exit(1);
	}
}

int main(void)
{
	char cmdline[1024];
	char ip_s[64] = "10.0.2.15", mask_s[64] = "255.255.255.0", port_s[16] = "3000";
	struct in_addr ip, mask;
	struct ifreq ifr;
	int fd, s;

	mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);
	mount("proc", "/proc", "proc", 0, NULL);
	mount("sysfs", "/sys", "sysfs", 0, NULL);

	cmdline[0] = '\0';
	fd = open("/proc/cmdline", O_RDONLY);
	if (fd >= 0) {
		ssize_t n = read(fd, cmdline, sizeof(cmdline) - 1);
		if (n > 0)
			cmdline[n] = '\0';
		close(fd);
	}
	(void)cfg_val(cmdline, "nk_ip", ip_s, sizeof(ip_s));
	(void)cfg_val(cmdline, "nk_mask", mask_s, sizeof(mask_s));
	(void)cfg_val(cmdline, "nk_port", port_s, sizeof(port_s));
	if (inet_aton(ip_s, &ip) == 0 || inet_aton(mask_s, &mask) == 0) {
		printf("micro-httpd-init: bad nk_ip/nk_mask\n");
		return 1;
	}

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s < 0) {
		printf("micro-httpd-init: socket failed\n");
		return 1;
	}
	memset(&ifr, 0, sizeof(ifr));
	snprintf(ifr.ifr_name, IFNAMSIZ, "eth0");
	if (ioctl(s, SIOCGIFINDEX, &ifr) < 0) {
		printf("micro-httpd-init: eth0 missing: %s\n", strerror(errno));
		return 1;
	}
	set_if(s, SIOCSIFADDR, &ifr, &ip, "SIOCSIFADDR");
	set_if(s, SIOCSIFNETMASK, &ifr, &mask, "SIOCSIFNETMASK");
	if (ioctl(s, SIOCGIFFLAGS, &ifr) < 0) {
		printf("micro-httpd-init: SIOCGIFFLAGS: %s\n", strerror(errno));
		return 1;
	}
	ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
	set_if(s, SIOCSIFFLAGS, &ifr, NULL, "SIOCSIFFLAGS");

	printf("micro-httpd: serving on :%s over linux-qemu\n", port_s);
	fflush(stdout);
	execl("/app", "micro-httpd", port_s, (char *)NULL);
	printf("micro-httpd-init: exec /app failed: %s\n", strerror(errno));
	return 1;
}
