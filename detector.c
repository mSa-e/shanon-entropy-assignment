
#include "detector.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <dirent.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdint.h>
#include <time.h>

#define FILE_LIMIT (1024 * 1024)
#define LOW_ENTROPY 5.5
#define HIGH_ENTROPY 7.0
#define TIME_WINDOW 5
#define MIN_CHANGES 5
#define HISTORY_MAX 1024
#define PATH_CAP 4096

typedef struct
{
    char path[PATH_CAP];
    double entropy;
    time_t transition_time;
    int used;
} FileHistory;

static FileHistory history[HISTORY_MAX];

static int get_file_entropy(const char *path, double *result)
{
    if (path == NULL || result == NULL)
        return -1;

    struct stat st;

    if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode))
        return -1;

    int fd = open(path, O_RDONLY | O_NOFOLLOW);

    if (fd < 0)
        return -1;

    struct stat fst;

    if (fstat(fd, &fst) != 0 ||
        !S_ISREG(fst.st_mode) ||
        fst.st_dev != st.st_dev ||
        fst.st_ino != st.st_ino)
    {
        close(fd);
        return -1;
    }

    uint8_t *buf = malloc(FILE_LIMIT);

    if (buf == NULL)
    {
        close(fd);
        return -1;
    }

    size_t total = 0;

    while (total < FILE_LIMIT)
    {
        ssize_t n = read(fd, buf + total, FILE_LIMIT - total);

        if (n < 0)
        {
            if (errno == EINTR)
                continue;

            free(buf);
            close(fd);
            return -1;
        }

        if (n == 0)
            break;

        total += (size_t)n;
    }

    close(fd);

    *result = shannon_entropy(buf, total);

    free(buf);

    return 0;
}

double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0)
        return 0.0;

    size_t freq[256] = {0};

    for (size_t i = 0; i < len; i++)
        freq[buf[i]]++;

    double entropy = 0.0;

    for (int i = 0; i < 256; i++)
    {
        if (freq[i] > 0)
        {
            double p = (double)freq[i] / (double)len;
            entropy -= p * log2(p);
        }
    }

    return entropy;
}

int looks_encrypted(const char *path, double threshold)
{
    double entropy;

    if (get_file_entropy(path, &entropy) != 0)
        return -1;

    struct stat st;

    if (stat(path, &st) != 0)
        return -1;
    if (st.st_size == 0)
        return 0;

    return entropy >= threshold ? 1 : 0;
}

size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL || max == 0)
        return 0;

    int dirfd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);

    if (dirfd < 0)
        return 0;

    DIR *dp = fdopendir(dirfd);

    if (dp == NULL)
    {
        close(dirfd);
        return 0;
    }

    size_t count = 0;
    size_t dir_len = strlen(dir);
    int need_slash = dir_len > 0 && dir[dir_len - 1] != '/';

    if (dir_len > PATH_CAP - 2)
    {
        closedir(dp);
        return 0;
    }

    struct dirent *entry;

    while ((entry = readdir(dp)) != NULL)
    {
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0)
            continue;

        size_t name_len = strlen(entry->d_name);
        size_t prefix_len = dir_len + (size_t)need_slash;

        if (name_len > PATH_CAP - prefix_len - 1)
            continue;

        char path[PATH_CAP];

        memcpy(path, dir, dir_len);

        size_t pos = dir_len;

        if (need_slash)
            path[pos++] = '/';

        memcpy(path + pos, entry->d_name, name_len);
        path[pos + name_len] = '\0';

        double entropy;

        if (get_file_entropy(path, &entropy) != 0)
            continue;

        time_t now = time(NULL);

        int found = -1;
        int empty = -1;

        for (int i = 0; i < HISTORY_MAX; i++)
        {
            if (history[i].used &&
                strcmp(history[i].path, path) == 0)
            {
                found = i;
                break;
            }

            if (!history[i].used && empty == -1)
                empty = i;
        }

        if (found == -1 && empty != -1)
        {
            found = empty;

            strcpy(history[found].path, path);
            history[found].entropy = entropy;
            history[found].transition_time = 0;
            history[found].used = 1;
        }
        else if (found != -1)
        {
            if (history[found].entropy <= LOW_ENTROPY &&
                entropy >= HIGH_ENTROPY)
            {
                history[found].transition_time = now;
            }

            history[found].entropy = entropy;
        }

        if (entropy >= threshold && count < max)
        {
            char *copy = malloc(strlen(path) + 1);

            if (copy != NULL)
            {
                strcpy(copy, path);
                flagged[count++] = copy;
            }
        }
    }

    closedir(dp);

    int changes = 0;
    time_t now = time(NULL);

    for (int i = 0; i < HISTORY_MAX; i++)
    {
        if (history[i].used &&
            history[i].transition_time != 0 &&
            now - history[i].transition_time <= TIME_WINDOW &&
            now >= history[i].transition_time)
        {
            changes++;
        }
    }

    if (changes >= MIN_CHANGES)
    {
        fprintf(stderr,
                "WARNING: Possible ransomware activity detected in %s\n",
                dir);
    }

    return count;
}
