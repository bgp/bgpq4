#include <stdio.h>
#include <stdlib.h>

#include "sx_prefix.h"

int debug_expander;

static void
check_range(int family, unsigned int limit, char *range, unsigned int count,
    unsigned int length)
{
	struct sx_radix_tree tree = { .family = family };
	struct sx_radix_node *n;

	if (!sx_prefix_range_parse(&tree, family, limit, range))
		goto fail;
	while ((n = tree.head) != NULL) {
		while (n->isGlue)
			n = n->l ? n->l : n->r;
		if (!count || n->prefix->masklen != length)
			goto fail;
		count--;
		sx_radix_tree_unlink(&tree, n);
	}
	if (!count)
		return;
fail:
	fprintf(stderr, "Unexpected expansion of %s\n", range);
	exit(1);
}

int
main(void)
{
	check_range(AF_INET, 32, (char[]){"192.0.2.0/24^25"}, 2, 25);
	check_range(AF_INET, 32, (char[]){"192.0.2.0/24^25-25"}, 2, 25);
	check_range(AF_INET, 24, (char[]){"192.0.2.0/24^25"}, 0, 25);
	check_range(AF_INET6, 128, (char[]){"2001:db8::/48^50"}, 4, 50);
	return 0;
}
