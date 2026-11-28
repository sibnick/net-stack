/* Header-backed adapters for Unikraft inline allocator functions. */
#include <stddef.h>
#include <uk/alloc.h>

struct uk_alloc *netkraft_uk_alloc_get_default(void)
{
	return uk_alloc_get_default();
}

void *netkraft_uk_malloc(struct uk_alloc *a, size_t size)
{
	return uk_malloc(a, size);
}

void *netkraft_uk_calloc(struct uk_alloc *a, size_t nmemb, size_t size)
{
	return uk_calloc(a, nmemb, size);
}

void *netkraft_uk_memalign(struct uk_alloc *a, size_t alignment, size_t size)
{
	return uk_memalign(a, alignment, size);
}

void netkraft_uk_free(struct uk_alloc *a, void *ptr)
{
	uk_free(a, ptr);
}
