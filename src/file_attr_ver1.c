// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) 2025 Red Hat, Inc.  All Rights Reserved.
 */

#include "global.h"
#include <sys/syscall.h>
#include <getopt.h>
#include <errno.h>
#include <inttypes.h>
#include <linux/fs.h>
#include <sys/stat.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>

#ifndef HAVE_FILE_GETATTR
#define __NR_file_getattr 468
#define __NR_file_setattr 469
#endif

#ifndef FILE_ATTR_SIZE_VER1
#define FILE_ATTR_SIZE_VER1 40
#endif

#ifndef AT_FILE_ATTR_MASKS
#define AT_FILE_ATTR_MASKS 0x001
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
	__u64 fa_xflags;	/* xflags field value (get/set) */
	__u32 fa_extsize;	/* extsize field value (get/set)*/
	__u32 fa_nextents;	/* nextents field value (get)   */
	__u32 fa_projid;	/* project identifier (get/set) */
	__u32 fa_cowextsize;	/* CoW extsize field value (get/set) */
	__u64 fa_xflags_rw_mask;/* supported writeable xflags (get) / flags to set (set) */
	__u64 fa_xflags_ro_mask;/* supported read-only xflags (get) */
};

_Static_assert(sizeof(struct file_attr_ver1) == FILE_ATTR_SIZE_VER1,
	       "struct file_attr_ver1 must be 40 bytes");

#define SPECIAL_FILE(x) \
	   (S_ISCHR((x)) \
	|| S_ISBLK((x)) \
	|| S_ISFIFO((x)) \
	|| S_ISLNK((x)) \
	|| S_ISSOCK((x)))

static struct option long_options[] = {
	{"set",			no_argument,		0,	's' },
	{"get",			no_argument,		0,	'g' },
	{"no-follow",		no_argument,		0,	'n' },
	{"at-cwd",		no_argument,		0,	'a' },
	{"set-nodump",		no_argument,		0,	'd' },
	{"invalid-at",		no_argument,		0,	'i' },
	{"too-big-arg",		no_argument,		0,	'b' },
	{"too-small-arg",	no_argument,		0,	'm' },
	{"new-fsx-flag",	no_argument,		0,	'x' },
	{"size",		required_argument,	0,	'z' },
	{"nonzero-tail",	no_argument,		0,	'T' },
	{"xflags",		required_argument,	0,	'X' },
	{"rw-mask",		required_argument,	0,	'w' },
	{"ro-mask",		required_argument,	0,	'o' },
	{"projid",		required_argument,	0,	'p' },
	{"extsize",		required_argument,	0,	'e' },
	{"cowextsize",		required_argument,	0,	'c' },
	{"no-rmw",		no_argument,		0,	'R' },
	{"null-path",		no_argument,		0,	'N' },
	{"print-masks",		no_argument,		0,	'M' },
	{"masks",		no_argument,		0,	'k' },
	{"no-masks",		no_argument,		0,	'K' },
	{0,			0,			0,	0 }
};

static struct xflags {
	uint64_t	flag;
	char		*shortname;
	char		*longname;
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
	{ FS_XFLAG_PROJID,		"9", "projid"		},
	{ FS_XFLAG_COMPR,		"R", "compr"		},
	{ FS_XFLAG_ENCRYPT,		"Y", "encrypt"		},
	{ FS_XFLAG_HASATTR,		"X", "has-xattr"	},
	{ 0, NULL, NULL }
};

static int
file_getattr(
		int			dfd,
		const char		*filename,
		void			*fsx,
		size_t			usize,
		unsigned int		at_flags)
{
	return syscall(__NR_file_getattr, dfd, filename, fsx, usize, at_flags);
}

static int
file_setattr(
		int			dfd,
		const char		*filename,
		const void		*fsx,
		size_t			usize,
		unsigned int		at_flags)
{
	return syscall(__NR_file_setattr, dfd, filename, fsx, usize, at_flags);
}

static void
print_xflags(
	uint64_t	flags,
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
		printf(" %s ", fname);
	if (doeol)
		fputs("\n", stdout);
}

int main(int argc, char *argv[])
{
	int error;
	int c;
	const char *path = NULL;
	const char *path1 = NULL;
	const char *path2 = NULL;
	const char *err_path;
	unsigned int at_flags = 0;
	uint64_t or_xflags = 0;
	uint64_t exact_xflags = 0;
	uint64_t rw_mask = 0;
	uint64_t ro_mask = 0;
	uint32_t projid = 0;
	uint32_t extsize = 0;
	uint32_t cowextsize = 0;
	bool has_exact_xflags = false;
	bool has_rw_mask = false;
	bool has_ro_mask = false;
	bool has_projid = false;
	bool has_extsize = false;
	bool has_cowextsize = false;
	bool no_rmw = false;
	bool null_path = false;
	bool nonzero_tail = false;
	bool print_masks = false;
	bool force_masks = false;
	bool no_masks = false;
	int action = 0; /* 0 get; 1 set */
	union {
		struct file_attr_ver1 fa;
		unsigned char raw[4096];
	} buf = { };
	size_t fa_size = sizeof(struct file_attr_ver1);
	struct stat status;
	int fd;
	int at_fdcwd = 0;
	uint64_t unknwon_fa_flag = 0;

	while (1) {
		int option_index = 0;

		c = getopt_long_only(argc, argv, "", long_options,
				&option_index);
		if (c == -1)
			break;

		switch (c) {
		case 's':
			action = 1;
			break;
		case 'g':
			action = 0;
			break;
		case 'n':
			at_flags |= AT_SYMLINK_NOFOLLOW;
			break;
		case 'a':
			at_fdcwd = 1;
			break;
		case 'd':
			or_xflags |= FS_XFLAG_NODUMP;
			if (!has_rw_mask)
				rw_mask |= FS_XFLAG_NODUMP;
			break;
		case 'i':
			at_flags |= (1 << 25);
			break;
		case 'b':
			fa_size = getpagesize() + 1;
			break;
		case 'm':
			fa_size = 19;
			break;
		case 'x':
			unknwon_fa_flag = (1ULL << 27);
			break;
		case 'z':
			fa_size = strtoul(optarg, NULL, 0);
			break;
		case 'T':
			nonzero_tail = true;
			break;
		case 'X':
			exact_xflags = strtoull(optarg, NULL, 0);
			has_exact_xflags = true;
			break;
		case 'w':
			rw_mask = strtoull(optarg, NULL, 0);
			has_rw_mask = true;
			break;
		case 'o':
			ro_mask = strtoull(optarg, NULL, 0);
			has_ro_mask = true;
			break;
		case 'p':
			projid = strtoul(optarg, NULL, 0);
			has_projid = true;
			break;
		case 'e':
			extsize = strtoul(optarg, NULL, 0);
			has_extsize = true;
			break;
		case 'c':
			cowextsize = strtoul(optarg, NULL, 0);
			has_cowextsize = true;
			break;
		case 'R':
			no_rmw = true;
			break;
		case 'N':
			null_path = true;
			break;
		case 'M':
			print_masks = true;
			break;
		case 'k':
			force_masks = true;
			break;
		case 'K':
			no_masks = true;
			break;
		default:
			goto usage;
		}
	}

	if (!path1 && optind < argc)
		path1 = argv[optind++];
	if (!path2 && optind < argc)
		path2 = argv[optind++];

	if (!path1)
		goto usage;

	if (at_fdcwd) {
		fd = AT_FDCWD;
		path = path1;
	} else if (!path2) {
		error = stat(path1, &status);
		if (error) {
			fprintf(stderr,
"Can not get file status of %s: %s\n", path1, strerror(errno));
			return error;
		}

		if (SPECIAL_FILE(status.st_mode)) {
			fprintf(stderr,
"Can not open special file %s without parent dir: %s\n", path1, strerror(errno));
			return errno;
		}

		fd = open(path1, O_RDONLY);
		if (fd == -1) {
			fprintf(stderr, "Can not open %s: %s\n", path1,
					strerror(errno));
			return errno;
		}
	} else {
		fd = open(path1, O_RDONLY);
		if (fd == -1) {
			fprintf(stderr, "Can not open %s: %s\n", path1,
					strerror(errno));
			return errno;
		}
		path = path2;
	}

	if (!path || null_path) {
		at_flags |= AT_EMPTY_PATH;
		if (null_path)
			path = NULL;
	}

	if (force_masks)
		at_flags |= AT_FILE_ATTR_MASKS;
	else if (!no_masks && fa_size >= FILE_ATTR_SIZE_VER1 &&
		 !(action == 1 && has_rw_mask && rw_mask == 0))
		at_flags |= AT_FILE_ATTR_MASKS;

	err_path = path ? path : (path1 ? path1 : "(null)");

	if (!no_rmw) {
		if (action == 0 && fa_size > sizeof(buf.fa) &&
		    fa_size <= sizeof(buf.raw))
			memset(buf.raw, 0xaa, fa_size);

		error = file_getattr(fd, path, &buf, fa_size, at_flags);
		if (error) {
			fprintf(stderr, "Can not get fsxattr on %s: %s\n",
				err_path, strerror(errno));
			return error;
		}

		if (action == 0 && fa_size > sizeof(buf.fa) &&
		    fa_size <= sizeof(buf.raw)) {
			for (size_t i = sizeof(buf.fa); i < fa_size; i++) {
				if (buf.raw[i] != 0) {
					fprintf(stderr,
"Trailing byte %zu not zeroed: 0x%02x\n", i, buf.raw[i]);
					return 1;
				}
			}
		}
	} else {
		error = 0;
	}

	if (action) {
		if (has_exact_xflags)
			buf.fa.fa_xflags = exact_xflags | unknwon_fa_flag;
		else
			buf.fa.fa_xflags |= (or_xflags | unknwon_fa_flag);

		if (has_rw_mask || or_xflags)
			buf.fa.fa_xflags_rw_mask = rw_mask;
		if (has_ro_mask)
			buf.fa.fa_xflags_ro_mask = ro_mask;
		if (has_projid)
			buf.fa.fa_projid = projid;
		if (has_extsize)
			buf.fa.fa_extsize = extsize;
		if (has_cowextsize)
			buf.fa.fa_cowextsize = cowextsize;
		if (nonzero_tail && fa_size > sizeof(buf.fa) &&
		    fa_size <= sizeof(buf.raw))
			buf.raw[sizeof(buf.fa)] = 0xaa;

		error = file_setattr(fd, path, &buf, fa_size, at_flags);
		if (error) {
			fprintf(stderr, "Can not set fsxattr on %s: %s\n",
				err_path, strerror(errno));
			return error;
		}
	} else {
		const char *display = path2 ? path : path1;

		print_xflags(buf.fa.fa_xflags, 0, 1, display, 0, !print_masks);
		if (print_masks) {
			printf("xflags=0x%" PRIx64 " rw=0x%" PRIx64 " ro=0x%" PRIx64
			       " projid=%u extsize=%u cowextsize=%u\n",
			       (uint64_t)buf.fa.fa_xflags,
			       (uint64_t)buf.fa.fa_xflags_rw_mask,
			       (uint64_t)buf.fa.fa_xflags_ro_mask,
			       buf.fa.fa_projid,
			       buf.fa.fa_extsize,
			       buf.fa.fa_cowextsize);
		}
	}

	return error;

usage:
	printf("Usage: %s [options]\n", argv[0]);
	printf("Options:\n");
	printf("\t--get, -g\t\tget filesystem inode attributes\n");
	printf("\t--set, -s\t\tset filesystem inode attributes\n");
	printf("\t--at-cwd, -a\t\topen file at current working directory\n");
	printf("\t--no-follow, -n\t\tdon't follow symlinks\n");
	printf("\t--set-nodump, -d\tset FS_XFLAG_NODUMP on an inode\n");
	printf("\t--invalid-at, -i\tUse invalid AT_* flag\n");
	printf("\t--too-big-arg, -b\tSet fsxattr size bigger than PAGE_SIZE\n");
	printf("\t--too-small-arg, -m\tSet fsxattr size to 19 bytes\n");
	printf("\t--new-fsx-flag, -x\tUse unknown fa_xflags flag\n");
	printf("\t--size N\t\tSet file_attr struct size to N bytes\n");
	printf("\t--nonzero-tail\t\tSet non-zero trailing byte when size > 40\n");
	printf("\t--xflags VAL\t\tSet fa_xflags directly\n");
	printf("\t--rw-mask VAL\t\tSet fa_xflags_rw_mask\n");
	printf("\t--ro-mask VAL\t\tSet fa_xflags_ro_mask\n");
	printf("\t--projid VAL\t\tSet fa_projid\n");
	printf("\t--extsize VAL\t\tSet fa_extsize\n");
	printf("\t--cowextsize VAL\tSet fa_cowextsize\n");
	printf("\t--no-rmw\t\tSkip pre-read before file_setattr\n");
	printf("\t--null-path\t\tPass NULL filename with AT_EMPTY_PATH\n");
	printf("\t--print-masks\t\tPrint xflags, masks, and value fields\n");
	printf("\t--masks\t\t\tForce AT_FILE_ATTR_MASKS (even with --rw-mask 0)\n");
	printf("\t--no-masks\t\tOmit AT_FILE_ATTR_MASKS\n");

	return 1;
}
