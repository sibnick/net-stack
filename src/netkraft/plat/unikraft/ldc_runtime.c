/* Adapter for the LDC runtime hook that betterC slice assignment still
   references when unikraft links without druntime. LDC lowers a slice
   assignment of non-trivially-inlineable elements to a call to
   _d_array_slice_copy(dst, dstLen, src, srcLen, elemSize). It copies
   min(dstLen, srcLen) * elemSize bytes. Unikraft provides memcpy and
   the uk_* helpers, but not this LDC-specific symbol, so netkraft
   supplies it. Verify the signature against the compiler with
   `ldc2 -output-ll` if the linker or runtime reports a mismatch. */
#include <stddef.h>

void _d_array_slice_copy(void *dst, size_t dstLen, const void *src, size_t srcLen,
        size_t elemSize)
{
	unsigned char *d = dst;
	const unsigned char *s = src;
	size_t n = dstLen < srcLen ? dstLen : srcLen;
	size_t bytes = n * elemSize;

	while (bytes--)
		*d++ = *s++;
}