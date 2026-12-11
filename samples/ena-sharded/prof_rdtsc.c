/*
 * rdtsc helper for the pump cycle profile (ticket 5b38339046).
 *
 * The D pump calls this under -d-version=ProfRdtsc only. The helper
 * stays compiled into every build so the linker contract does not
 * change between the plain and the profile build.
 *
 * Unikraft builds against a freestanding toolchain with no
 * x86intrin.h, so the counter read is inline assembly.
 */

#include <stdint.h>

uint64_t netkraft_prof_rdtsc(void)
{
	uint32_t lo, hi;

	__asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
	return ((uint64_t)hi << 32) | lo;
}