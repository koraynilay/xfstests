// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) 2026 koraynilay.  All Rights Reserved.
 *
 * Taken from file_attr.c and modified to be a minimal
 * file_getattr()/file_setattr() helper for FILE_ATTR_SIZE_VER1
 * (fa_xflags_rw_mask/fa_xflags_ro_mask and AT_FILEATTR_MASKS).
 */

#include "global.h"
#include <sys/syscall.h>
#include <getopt.h>
#include <errno.h>
#include <linux/fs.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>

#ifndef HAVE_FILE_GETATTR
#define __NR_file_getattr 468
#define __NR_file_setattr 469
#endif

#ifndef AT_FILEATTR_MASKS
#define AT_FILEATTR_MASKS 0x001
#endif

#ifndef FS_XFLAG_VERITY
#define FS_XFLAG_VERITY		0x00020000
#endif
#ifndef FS_XFLAG_CASEFOLD
#define FS_XFLAG_CASEFOLD	0x00040000
#endif
#ifndef FS_XFLAG_CASENONPRESERVING
#define FS_XFLAG_CASENONPRESERVING 0x00080000
#endif
#ifndef FS_XFLAG_PROJID
#define FS_XFLAG_PROJID		0x00100000
#endif
#ifndef FS_XFLAG_COMPR
#define FS_XFLAG_COMPR		0x00200000
#endif
#ifndef FS_XFLAG_ENCRYPT
#define FS_XFLAG_ENCRYPT	0x00400000
#endif

struct file_attr_ver1 {
	__u64	fa_xflags;		/* xflags field value (get/set) */
	__u32	fa_extsize;		/* extsize field value (get/set) */
	__u32	fa_nextents;		/* nextents field value (get) */
	__u32	fa_projid;		/* project identifier (get/set) */
	__u32	fa_cowextsize;		/* CoW extsize field value (get/set) */
	__u64	fa_xflags_rw_mask;	/* supported writable / set mask */
	__u64	fa_xflags_ro_mask;	/* supported read-only xflags (get) */
};

static struct option long_options[] = {
	{"get",			no_argument,		0,	'g' },
	{"set",			no_argument,		0,	's' },
	{"masks",		no_argument,		0,	'm' },
	{"size",		required_argument,	0,	'z' },
	{"getflags",		required_argument,	0,	'f' },
	{"verbose",		no_argument,		0,	'v' },
	{"xflags",		required_argument,	0,	'x' },
	{"rw-mask",		required_argument,	0,	'w' },
	{"ro-mask",		required_argument,	0,	'o' },
	{"projid",		required_argument,	0,	'p' },
	{"extsize",		required_argument,	0,	'e' },
	{"cowextsize",		required_argument,	0,	'c' },
	{0,			0,			0,	0 }
};

static struct xflags {
	__u64	flag;
	char	*shortname;
	char	*longname;
} xflags[] = {
	{ FS_XFLAG_REALTIME,		"r", "realtime"		},
	{ FS_XFLAG_PREALLOC,		"p", "prealloc"		},
	{ FS_XFLAG_IMMUTABLE,		"i", "immutable"	},
	{ FS_XFLAG_APPEND,		"a", "append-only"	},
	{ FS_XFLAG_SYNC,		"s", "sync"		},
	{ FS_XFLAG_NOATIME,		"A", "no-atime"		},
	{ FS_XFLAG_NODUMP,		"d", "no-dump"		},
	{ FS_XFLAG_RTINHERIT,		"t", "rt-inherit"	},
	{ FS_XFLAG_PROJINHERIT,		"P", "proj-inherit"	},
	{ FS_XFLAG_NOSYMLINKS,		"n", "nosymlinks"	},
	{ FS_XFLAG_EXTSIZE,		"e", "extsize"		},
	{ FS_XFLAG_EXTSZINHERIT,	"E", "extsz-inherit"	},
	{ FS_XFLAG_NODEFRAG,		"f", "no-defrag"	},
	{ FS_XFLAG_FILESTREAM,		"S", "filestream"	},
	{ FS_XFLAG_DAX,			"x", "dax"		},
	{ FS_XFLAG_COWEXTSIZE,		"C", "cowextsize"	},
	{ FS_XFLAG_VERITY,		"v", "verity"		},
	{ FS_XFLAG_CASEFOLD,		"F", "casefold"		},
	{ FS_XFLAG_CASENONPRESERVING,	"N", "casenonpreserving"},
	{ FS_XFLAG_PROJID,		"J", "projid"		},
	{ FS_XFLAG_COMPR,		"c", "compr"		},
	{ FS_XFLAG_ENCRYPT,		"Y", "encrypt"		},
	{ FS_XFLAG_HASATTR,		"X", "has-xattr"	},
	{ 0, NULL, NULL }
};

static int
file_getattr(
		int			dfd,
		const char		*filename,
		struct file_attr_ver1	*fsx,
		size_t			usize,
		unsigned int		at_flags)
{
	return syscall(__NR_file_getattr, dfd, filename, fsx, usize, at_flags);
}

static int
file_setattr(
		int			dfd,
		const char		*filename,
		struct file_attr_ver1	*fsx,
		size_t			usize,
		unsigned int		at_flags)
{
	return syscall(__NR_file_setattr, dfd, filename, fsx, usize, at_flags);
}

static void
print_xflags(
	__u64		flags,
	int		verbose,
	int		dofname,
	const char	*fname,
	int		dobraces,
	int		doeol)
{
	struct xflags	*p;
	int		first = 1;

	if (dobraces)
		fputs("[", stdout);
	for (p = xflags; p->flag; p++) {
		if (flags & p->flag) {
			if (verbose) {
				if (first)
					first = 0;
				else
					fputs(", ", stdout);
				fputs(p->longname, stdout);
			} else {
				fputs(p->shortname, stdout);
			}
		} else if (!verbose) {
			fputs("-", stdout);
		}
	}
	if (dobraces)
		fputs("]", stdout);
	if (dofname)
		printf(" %s", fname);
	if (doeol)
		fputs("\n", stdout);
}

int main(int argc, char *argv[])
{
	union {
		struct file_attr_ver1 fa;
		unsigned char padding_for_size_48[64];
	} u;
	unsigned long long bits = ~0ULL;
	unsigned int at_flags = 0;
	size_t fa_size = sizeof(struct file_attr_ver1);
	int get = 0, set = 0, verbose = 0;
	int c, dfd, ret;

	memset(&u, 0, sizeof(u));
	while (1) {
		int option_index = 0;

		c = getopt_long_only(argc, argv, "gsmvz:f:x:w:o:p:e:c:",
				     long_options, &option_index);
		if (c == -1)
			break;
		switch (c) {
		case 'g':
			get = 1;
			break;
		case 's':
			set = 1;
			break;
		case 'm':
			at_flags |= AT_FILEATTR_MASKS;
			break;
		case 'v':
			verbose = 1;
			break;
		case 'z':
			fa_size = strtoul(optarg, NULL, 0);
			break;
		case 'f':
			bits = strtoull(optarg, NULL, 0);
			break;
		case 'x':
			u.fa.fa_xflags = strtoull(optarg, NULL, 0);
			break;
		case 'w':
			u.fa.fa_xflags_rw_mask = strtoull(optarg, NULL, 0);
			break;
		case 'o':
			u.fa.fa_xflags_ro_mask = strtoull(optarg, NULL, 0);
			break;
		case 'p':
			u.fa.fa_projid = strtoul(optarg, NULL, 0);
			break;
		case 'e':
			u.fa.fa_extsize = strtoul(optarg, NULL, 0);
			break;
		case 'c':
			u.fa.fa_cowextsize = strtoul(optarg, NULL, 0);
			break;
		default:
			goto usage;
		}
	}
	if (get == set || optind + 2 != argc || fa_size > sizeof(u))
		goto usage;

	dfd = open(argv[optind], O_RDONLY);
	if (dfd < 0) {
		perror(argv[optind]);
		return 1;
	}

	if (set)
		ret = file_setattr(dfd, argv[optind + 1], &u.fa, fa_size, at_flags);
	else
		ret = file_getattr(dfd, argv[optind + 1], &u.fa, fa_size, at_flags);
	if (ret) {
		fprintf(stderr, "%s: %s\n",
			set ? "file_setattr" : "file_getattr", strerror(errno));
		return 1;
	}

	if (get) {
		print_xflags(u.fa.fa_xflags & bits, 0, 1, argv[optind + 1], 0, 1);
		if (verbose)
			printf("rw=0x%llx ro=0x%llx projid=%u extsize=%u cowextsize=%u\n",
			       (unsigned long long)u.fa.fa_xflags_rw_mask & bits,
			       (unsigned long long)u.fa.fa_xflags_ro_mask & bits,
			       u.fa.fa_projid,
			       u.fa.fa_extsize,
			       u.fa.fa_cowextsize);
	}
	return 0;

usage:
	printf("Usage: %s [options] dir path\n", argv[0]);
	printf("Options:\n");
	printf("\t--get, -g\t\tget filesystem inode attributes\n");
	printf("\t--set, -s\t\tset filesystem inode attributes\n");
	printf("\t--masks, -m\t\tpass AT_FILEATTR_MASKS\n");
	printf("\t--size, -z N\t\tstruct size (default 40, max 64)\n");
	printf("\t--getflags, -f VAL\tonly print these xflags/mask bits (get)\n");
	printf("\t--verbose, -v\t\talso print masks, projid, extsize and cowextsize (get)\n");
	printf("\t--xflags, -x VAL\tset fa_xflags\n");
	printf("\t--rw-mask, -w VAL\tset fa_xflags_rw_mask\n");
	printf("\t--ro-mask, -o VAL\tset fa_xflags_ro_mask\n");
	printf("\t--projid, -p VAL\tset fa_projid\n");
	printf("\t--extsize, -e VAL\tset fa_extsize\n");
	printf("\t--cowextsize, -c VAL\tset fa_cowextsize\n");

	return 1;
}
