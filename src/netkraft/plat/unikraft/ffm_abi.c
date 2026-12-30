/* Unikraft FFM ABI platform glue.
 *
 * The table registry lives in src/netkraft/ffm/registry.d. This file installs
 * the Unikraft lock synchronization hook for default activate() and publishes
 * the table address in NETKRAFT_FFM_TABLE with uk_pr_info logging.
 */
#include <uk/config.h>
#include <uk/print.h>

#include <stdlib.h>

#include "netkraft/ffm/ffm_abi.h"

extern void netkraft_posix_lock(void);
extern void netkraft_posix_unlock(void);

static void netkraft_uk_ffm_post_activate(void)
{
	/* Synchronize with any in-flight POSIX pump poll before returning. */
	netkraft_posix_lock();
	netkraft_posix_unlock();
}

__attribute__((constructor))
static void netkraft_uk_ffm_init(void)
{
	netkraft_ffm_set_activate_hook(netkraft_uk_ffm_post_activate);
}

int netkraft_ffm_publish_env(void)
{
	const struct netkraft_ffm_abi *abi;
	char addr_buf[32];

	netkraft_ffm_set_activate_hook(netkraft_uk_ffm_post_activate);
	abi = netkraft_ffm_get_abi();
	if (!abi)
		return -1;
	if (netkraft_ffm_format_addr(addr_buf, sizeof(addr_buf)) <= 0)
		return -1;
	if (setenv(NK_FFM_ENV_VAR, addr_buf, 1) != 0)
		return -1;
	uk_pr_info("netkraft-ffm: published v%u ABI table (%u bytes) at %s\n",
		   abi->version, abi->struct_size, addr_buf);
	return 0;
}
