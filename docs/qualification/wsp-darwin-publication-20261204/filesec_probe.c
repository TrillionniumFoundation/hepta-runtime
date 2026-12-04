/* Copyright 2026 Muvon Un Limited */
/* Copyright 2026 TrillionniumFoundation */
/* SPDX-License-Identifier: Apache-2.0 */
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <sys/acl.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <stdio.h>

int main(int argc, char **argv) {
	if (argc != 2) return 2;
	int fd = open(argv[1], O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
	if (fd < 0) return 3;
	struct stat status;
	struct statfs volume;
	filesec_t security = filesec_init();
	if (!security) { close(fd); return 4; }
	errno = 0;
	int stat_result = fstatx_np(fd, &status, security);
	int stat_errno = errno;
	int present = -1;
	errno = 0;
	int query_result = filesec_query_property(security, FILESEC_ACL, &present);
	int query_errno = errno;
	errno = 0;
	int fs_result = fstatfs(fd, &volume);
	int fs_errno = errno;
	printf("{\"FILESEC_ACL\":%d,\"stat_result\":%d,\"stat_errno\":%d,"
		"\"query_result\":%d,\"query_errno\":%d,\"acl_property_present\":%d,"
		"\"fs_result\":%d,\"fs_errno\":%d,\"ignore_ownership\":%d,"
		"\"mode\":%u,\"stat_size\":%zu}\n",
		FILESEC_ACL, stat_result, stat_errno, query_result, query_errno, present,
		fs_result, fs_errno,
		fs_result == 0 ? !!(volume.f_flags & MNT_IGNORE_OWNERSHIP) : -1,
		stat_result == 0 ? status.st_mode & 0777 : 0, sizeof(struct stat));
	filesec_free(security);
	close(fd);
	return stat_result || query_result || fs_result ? 1 : 0;
}
