#define FUSE_USE_VERSION 31
#include <fuse3/fuse.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct pnt_callbacks {
    int (*stat)(const char *, uint64_t, int *, int64_t *, int64_t *);
    int (*open)(const char *, int, uint64_t *);
    int (*read)(uint64_t, void *, int, int64_t);
    int (*entry)(uint64_t, int64_t, char *, int);
    void (*close)(uint64_t);
};

static struct pnt_callbacks *callbacks(void)
{
    return fuse_get_context()->private_data;
}

static int pnt_stat(const char *path, struct stat *st, struct fuse_file_info *fi)
{
    int directory;
    int64_t size, modified;
    int result = callbacks()->stat(path, fi ? fi->fh : 0, &directory, &size, &modified);
    if (result < 0) return result;
    memset(st, 0, sizeof(*st));
    st->st_mode = directory ? S_IFDIR | 0500 : S_IFREG | 0400;
    st->st_nlink = directory ? 2 : 1;
    st->st_uid = geteuid();
    st->st_gid = getegid();
    st->st_size = size;
    st->st_mtime = modified;
    st->st_ctime = modified;
    st->st_atime = modified;
    return 0;
}

static int pnt_open(const char *path, struct fuse_file_info *fi)
{
    if ((fi->flags & O_ACCMODE) != O_RDONLY) return -EROFS;
    fi->direct_io = 1;
    return callbacks()->open(path, 0, &fi->fh);
}

static int pnt_opendir(const char *path, struct fuse_file_info *fi)
{
    return callbacks()->open(path, 1, &fi->fh);
}

static int pnt_read(const char *path, char *data, size_t size, off_t offset, struct fuse_file_info *fi)
{
    (void)path;
    if (size > 1024 * 1024) size = 1024 * 1024;
    return callbacks()->read(fi->fh, data, (int)size, offset);
}

static int pnt_readdir(const char *path, void *data, fuse_fill_dir_t fill, off_t offset,
    struct fuse_file_info *fi, enum fuse_readdir_flags flags)
{
    (void)path;
    (void)flags;
    if (offset < 0) return -EINVAL;
    for (int64_t index = offset;; index++) {
        char name[1024];
        int result = callbacks()->entry(fi->fh, index, name, sizeof(name));
        if (result <= 0) return result;
        if (fill(data, name, NULL, index + 1, 0)) return 0;
    }
}

static int pnt_release(const char *path, struct fuse_file_info *fi)
{
    (void)path;
    callbacks()->close(fi->fh);
    return 0;
}

static const struct fuse_operations operations = {
    .getattr = pnt_stat,
    .open = pnt_open,
    .opendir = pnt_opendir,
    .read = pnt_read,
    .readdir = pnt_readdir,
    .release = pnt_release,
    .releasedir = pnt_release,
};

struct fuse *pnt_fuse_mount(const char *path, struct pnt_callbacks *handlers, int *error)
{
    char *options[] = { "pnt", "-o", "ro,nodev,nosuid,noexec,default_permissions,fsname=pnt-storage,subtype=pnt-storage" };
    struct fuse_args args = FUSE_ARGS_INIT(3, options);
    struct fuse *session = fuse_new(&args, &operations, sizeof(operations), handlers);
    fuse_opt_free_args(&args);
    if (!session) { *error = EIO; return NULL; }
    if (fuse_mount(session, path) != 0) {
        *error = errno ? errno : EIO;
        fuse_destroy(session);
        return NULL;
    }
    *error = 0;
    return session;
}

int pnt_fuse_run(struct fuse *session)
{
    return fuse_loop(session);
}

void pnt_fuse_stop(struct fuse *session)
{
    fuse_exit(session);
    fuse_unmount(session);
}

void pnt_fuse_finish(struct fuse *session)
{
    fuse_destroy(session);
}
