#define FUSE_USE_VERSION 31
#include <fuse3/fuse.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/statvfs.h>
#include <unistd.h>

struct pnt_callbacks {
    int (*stat)(const char *, uint64_t, int *, int64_t *, int64_t *);
    int (*open)(const char *, int, uint64_t *);
    int (*read)(uint64_t, void *, int, int64_t);
    int (*entry)(uint64_t, int64_t, char *, int);
    void (*close)(uint64_t);
    int (*write)(uint64_t, const void *, int, int64_t);
    int (*change)(int, const char *, const char *, uint64_t, int64_t);
    int (*space)(int64_t *, int64_t *);
};

enum pnt_flags { PNT_DIRECTORY = 1, PNT_WRITE = 2, PNT_CREATE = 4, PNT_TRUNCATE = 8, PNT_APPEND = 16 };
enum pnt_change { PNT_FLUSH, PNT_RESIZE, PNT_MKDIR, PNT_UNLINK, PNT_RMDIR, PNT_RENAME };

static struct pnt_callbacks *callbacks(void)
{
    return fuse_get_context()->private_data;
}

static int pnt_stat(const char *path, struct stat *st, struct fuse_file_info *fi)
{
    int mode;
    int64_t size, modified;
    int result = callbacks()->stat(path, fi ? fi->fh : 0, &mode, &size, &modified);
    if (result < 0) return result;
    memset(st, 0, sizeof(*st));
    st->st_mode = (mode_t)mode;
    st->st_nlink = S_ISDIR(st->st_mode) ? 2 : 1;
    st->st_uid = geteuid();
    st->st_gid = getegid();
    st->st_size = size;
    st->st_blocks = (size + 511) / 512;
    st->st_mtime = modified;
    st->st_ctime = modified;
    st->st_atime = modified;
    return 0;
}

static int open_file(const char *path, struct fuse_file_info *fi, int flags)
{
    if ((fi->flags & O_ACCMODE) != O_RDONLY) flags |= PNT_WRITE;
    if (fi->flags & O_TRUNC) flags |= PNT_TRUNCATE;
    if (fi->flags & O_APPEND) flags |= PNT_APPEND;
    fi->direct_io = 1;
    return callbacks()->open(path, flags, &fi->fh);
}

static int pnt_open(const char *path, struct fuse_file_info *fi)
{
    return open_file(path, fi, 0);
}

static int pnt_create(const char *path, mode_t mode, struct fuse_file_info *fi)
{
    (void)mode;
    return open_file(path, fi, PNT_CREATE);
}

static int pnt_opendir(const char *path, struct fuse_file_info *fi)
{
    return callbacks()->open(path, PNT_DIRECTORY, &fi->fh);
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

static int pnt_write(const char *path, const char *data, size_t size, off_t offset, struct fuse_file_info *fi)
{
    (void)path;
    if (size > 1024 * 1024) size = 1024 * 1024;
    int written = callbacks()->write(fi->fh, data, (int)size, offset);
    if (written > 0 && (fi->flags & (O_SYNC | O_DSYNC))) {
        int result = callbacks()->change(PNT_FLUSH, path, NULL, fi->fh, 0);
        if (result < 0) return result;
    }
    return written;
}

static int pnt_flush(const char *path, struct fuse_file_info *fi)
{
    return callbacks()->change(PNT_FLUSH, path, NULL, fi->fh, 0);
}

static int pnt_fsync(const char *path, int datasync, struct fuse_file_info *fi)
{
    (void)datasync;
    return pnt_flush(path, fi);
}

static int pnt_truncate(const char *path, off_t size, struct fuse_file_info *fi)
{
    return callbacks()->change(PNT_RESIZE, path, NULL, fi ? fi->fh : 0, size);
}

static int pnt_mkdir(const char *path, mode_t mode)
{
    (void)mode;
    return callbacks()->change(PNT_MKDIR, path, NULL, 0, 0);
}

static int pnt_unlink(const char *path) { return callbacks()->change(PNT_UNLINK, path, NULL, 0, 0); }
static int pnt_rmdir(const char *path) { return callbacks()->change(PNT_RMDIR, path, NULL, 0, 0); }

static int pnt_reject_link(const char *source, const char *target)
{
    (void)source;
    (void)target;
    return -EOPNOTSUPP;
}

static int pnt_rename(const char *path, const char *target, unsigned flags)
{
    if (flags > 1) return -EINVAL;
    return callbacks()->change(PNT_RENAME, path, target, 0, flags);
}

static int pnt_statfs(const char *path, struct statvfs *stat)
{
    (void)path;
    int64_t total, free;
    int result = callbacks()->space(&total, &free);
    if (result < 0) return result;
    memset(stat, 0, sizeof(*stat));
    stat->f_bsize = stat->f_frsize = 4096;
    stat->f_blocks = total / stat->f_frsize;
    stat->f_bfree = stat->f_bavail = free / stat->f_frsize;
    stat->f_namemax = 255;
    return 0;
}

static const struct fuse_operations operations = {
    .getattr = pnt_stat,
    .open = pnt_open,
    .opendir = pnt_opendir,
    .read = pnt_read,
    .write = pnt_write,
    .create = pnt_create,
    .flush = pnt_flush,
    .fsync = pnt_fsync,
    .truncate = pnt_truncate,
    .mkdir = pnt_mkdir,
    .unlink = pnt_unlink,
    .rmdir = pnt_rmdir,
    .link = pnt_reject_link,
    .symlink = pnt_reject_link,
    .rename = pnt_rename,
    .statfs = pnt_statfs,
    .readdir = pnt_readdir,
    .release = pnt_release,
    .releasedir = pnt_release,
};

struct fuse *pnt_fuse_mount(const char *path, struct pnt_callbacks *handlers, int *error)
{
    char *options[] = { "pnt", "-o", "allow_other,nodev,nosuid,noexec,default_permissions,fsname=pnt-storage,subtype=pnt-storage" };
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
