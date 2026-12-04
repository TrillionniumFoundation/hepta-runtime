// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Qualification-only argv adapter; it does not change installed SSH files.
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    // Four pairs of read flags, -T, alias and one remote command.
    if (argc != 12 || strcmp(argv[10], QUALIFICATION_ALIAS) != 0)
        return 125;
    char *forwarded[14 + 1] = {argv[0], "-o", QUALIFICATION_PROXY};
    for (int i = 1; i < argc; ++i)
        forwarded[i + 2] = argv[i];
    execv("/usr/bin/ssh", forwarded);
    return 126;
}
