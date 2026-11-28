#include <stdio.h>

extern int netkraft_guest_init(void);
extern int netkraft_guest_poll(void);

int main(void)
{
	int rc = netkraft_guest_init();

	if (rc) {
		printf("NETKRAFT FAIL init %d\n", rc);
		return 1;
	}
	printf("NETKRAFT READY\n");
	printf("NETKRAFT ECHO udp:7 tcp:7\n");
	for (;;) {
		rc = netkraft_guest_poll();
		if (rc) {
			printf("NETKRAFT FAIL poll %d\n", rc);
			return 1;
		}
	}
}
