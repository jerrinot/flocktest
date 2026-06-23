/*
 * Copyright(C) 2022 Docker, Inc.
 *
 * Implementation based on shiftfs.c by James Bottomley, Seth Forshee and Christian Brauner
 */
#include <linux/btrfs.h>
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/mount.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/backing-file.h>
#include <linux/fsnotify.h>
#include <linux/fsnotify_backend.h>
#include <linux/namei.h>
#include <linux/module.h>
#include <linux/mount.h>
#include <linux/pagemap.h>
#include <linux/kernel.h>
#include <linux/magic.h>
#include <linux/parser.h>
#include <linux/security.h>
#include <linux/seq_file.h>
#include <linux/statfs.h>
#include <linux/slab.h>
#include <linux/splice.h>
#include <linux/user_namespace.h>
#include <linux/uidgid.h>
#include <linux/xattr.h>
#include <linux/posix_acl.h>
#include <linux/posix_acl_xattr.h>
#include <linux/uio.h>
#include <linux/fiemap.h>
#include <linux/workqueue.h>
#include <linux/fs_struct.h>

#define CREATE_TRACE_POINTS

#include "trace_fakeowner.h"

#define GRPCFUSE_OWNERSHIP_XATTR_NAME "com.docker.grpcfuse.ownership"
#define GRPCFUSE_OWNERSHIP_SPRINTF_FORMAT "{\"UID\":%d,\"GID\":%d}"
#define GRPCFUSE_OWNERSHIP_MODE_SPRINTF_FORMAT "{\"UID\":%d,\"GID\":%d,\"mode\":%o}"
#define GRPCFUSE_MODE_XATTR_NAME "com.docker.grpcfuse.mode"
#define GRPCFUSE_MODE_SPRINTF_FORMAT "{\"mode\":%o}"
#define GRPCFUSE_MODE_BITS                S_IALLUGO // 07777 --- rwx rwx rwx
#define GRPCFUSE_USER_CANT_READ_BIT       S_IRUSR   // 0400 --- r-- --- ---
#define GRPCFUSE_USER_CANT_WRITE_BIT      S_IWUSR   // 0200 --- -w- --- ---
#define GRPCFUSE_MODE_INVALID             010000
#define GRPCFUSE_MODE_ISVALID(x)            (x != GRPCFUSE_MODE_INVALID)

static bool debug_as_info = false;
module_param(debug_as_info,bool,0660);

static bool debug_uids = false;
module_param(debug_uids,bool,0660);

#define fakeowner_err(format, ...) pr_err("%s(%d) " format "\n", __FUNCTION__, __LINE__, ##__VA_ARGS__)
#define fakeowner_info(format, ...) pr_info("%s(%d) " format "\n", __FUNCTION__, __LINE__, ##__VA_ARGS__)
#define fakeowner_debug(format, ...) do { if (debug_as_info) \
										pr_info("%s(%d) " format "\n", __FUNCTION__, __LINE__, ##__VA_ARGS__); \
									else pr_debug("%s(%d) " format "\n", __FUNCTION__, __LINE__, ##__VA_ARGS__); } while (0)

struct kmem_cache *fakeowner_kmemcache;
struct kmem_cache *fakeowner_inode_cachep;

static int attr_cache_duration = 300 * 1000;
module_param(attr_cache_duration,int,0660);

struct fakeowner_super_info {
	struct vfsmount *mnt;
	struct fsnotify_group *group;
	struct fsnotify_mark *fsn_mark;
	struct user_namespace *userns;
	bool mark;
	unsigned int passthrough;
	unsigned int passthrough_mark;
	bool fakeowner;
};

struct fakeowner_inode {
	/** Inode data */
	struct inode inode;

	/** Time in jiffies until the file attributes are valid */
	kuid_t cache_owner;
	u64 uid_time;
	kuid_t uid; // stored in the lower user namespace
	u64 gid_time;
	kgid_t gid; // stored in the lower user namespace
	u64 mode_time;
	umode_t mode;
};

static inline struct fakeowner_inode *get_fakeowner_inode(struct inode *inode)
{
	return container_of(inode, struct fakeowner_inode, inode);
}

#define FAKEOWNER_CACHE_ATTRIBUTE_FUNCS(attribute, type) 								\
void fakeowner_cache_set_##attribute(struct inode *inode, type attribute)				\
{																						\
	struct fakeowner_inode *fi = get_fakeowner_inode(inode);							\
	u32 attribute32; 																	\
	*(type*)&attribute32 = attribute;	 												\
	fi->attribute##_time = get_jiffies_64() + msecs_to_jiffies(attr_cache_duration);	\
	fi->attribute = attribute;															\
	if (fi->cache_owner.val != current_fsuid().val) 											\
		fi->cache_owner = current_fsuid();												\
	fakeowner_debug("set " #attribute " d:%u o:%o", attribute32, attribute32);			\
}																						\
void fakeowner_cache_get_##attribute (struct inode *inode, type *attribute)				\
{																						\
	struct fakeowner_inode *fi = get_fakeowner_inode(inode);							\
	u32 attribute32; 																	\
	*(type*)&attribute32 = *attribute; 													\
	*attribute = fi->attribute;															\
	fakeowner_debug("get " #attribute " d:%u o:%o o:%o", attribute32, attribute32, *(u32*)attribute);			\
}																						\
static bool fakeowner_cache_is_valid_##attribute (struct inode *inode)					\
{																						\
	struct fakeowner_inode *fi = get_fakeowner_inode(inode);							\
	if (fi->cache_owner.val == current_fsuid().val) \
		return time_before64(get_jiffies_64(), fi->attribute##_time);					\
	return false;																		\
}																						\
static void fakeowner_cache_clear_##attribute (struct inode *inode)						\
{																						\
	struct fakeowner_inode *fi = get_fakeowner_inode(inode);							\
	fi->attribute##_time = 0;															\
	fi->cache_owner.val = 0;																\
	fakeowner_debug("clr " #attribute);													\
}

FAKEOWNER_CACHE_ATTRIBUTE_FUNCS(uid, kuid_t)
FAKEOWNER_CACHE_ATTRIBUTE_FUNCS(gid, kgid_t)
FAKEOWNER_CACHE_ATTRIBUTE_FUNCS(mode, umode_t)

static void fakeowner_fill_inode(struct inode *inode, unsigned long ino,
				 umode_t mode, dev_t dev,
				 struct dentry *dentry);

#define SHIFTFS_PASSTHROUGH_NONE 0
#define SHIFTFS_PASSTHROUGH_STAT 1
#define SHIFTFS_PASSTHROUGH_IOCTL 2
#define SHIFTFS_PASSTHROUGH_ALL                                                \
	(SHIFTFS_PASSTHROUGH_STAT | SHIFTFS_PASSTHROUGH_IOCTL)

static inline bool fakeowner_passthrough_ioctls(
					      struct fakeowner_super_info *info)
{
	if (!(info->passthrough & SHIFTFS_PASSTHROUGH_IOCTL))
		return false;

	return true;
}

static inline bool fakeowner_passthrough_statfs(
					      struct fakeowner_super_info *info)
{
	if (!(info->passthrough & SHIFTFS_PASSTHROUGH_STAT))
		return false;

	return true;
}

enum {
	OPT_MARK,
	OPT_PASSTHROUGH,
	OPT_FAKEOWNER,
	OPT_LAST,
};

/* global filesystem options */
static const match_table_t tokens = {
	{ OPT_MARK, "mark" },
	{ OPT_PASSTHROUGH, "passthrough=%u" },
	{ OPT_FAKEOWNER, "fakeowner" },
	{ OPT_LAST, NULL }
};

static kuid_t shift_kuid(struct user_namespace *from, struct user_namespace *to,
			 kuid_t kuid)
{
	uid_t uid = from_kuid(from, kuid);
	return make_kuid(to, uid);
}

static kgid_t shift_kgid(struct user_namespace *from, struct user_namespace *to,
			 kgid_t kgid)
{
	gid_t gid = from_kgid(from, kgid);
	return make_kgid(to, gid);
}

static void fakeowner_copyattr(struct inode *from, struct inode *to)
{
	struct user_namespace *from_ns = from->i_sb->s_user_ns;
	struct user_namespace *to_ns = to->i_sb->s_user_ns;

	to->i_uid = shift_kuid(from_ns, to_ns, from->i_uid);
	to->i_gid = shift_kgid(from_ns, to_ns, from->i_gid);
	to->i_mode = from->i_mode;
	inode_set_atime_to_ts(to, inode_get_atime(from));
	inode_set_mtime_to_ts(to, inode_get_mtime(from));
	inode_set_ctime_to_ts(to, inode_get_ctime(from));
	i_size_write(to, i_size_read(from));
}

static void fakeowner_copyflags(struct inode *from, struct inode *to)
{
	unsigned int mask = S_SYNC | S_IMMUTABLE | S_APPEND | S_NOATIME;

	inode_set_flags(to, from->i_flags & mask, mask);
}

static void fakeowner_file_accessed(struct file *file)
{
	struct inode *upperi, *loweri;

	if (file->f_flags & O_NOATIME)
		return;

	upperi = file_inode(file);
	loweri = upperi->i_private;

	if (!loweri)
		return;

	inode_set_mtime_to_ts(upperi, inode_get_mtime(loweri));
	inode_set_ctime_to_ts(upperi, inode_get_ctime(loweri));

	touch_atime(&file->f_path);
}

static int fakeowner_parse_mount_options(struct fakeowner_super_info *sbinfo,
					 char *options)
{
	char *p;
	substring_t args[MAX_OPT_ARGS];

	sbinfo->mark = false;
	sbinfo->passthrough = 0;
	sbinfo->fakeowner = false;

	while ((p = strsep(&options, ",")) != NULL) {
		int err, intarg, token;

		if (!*p)
			continue;

		token = match_token(p, tokens, args);
		switch (token) {
		case OPT_MARK:
			sbinfo->mark = true;
			break;
		case OPT_PASSTHROUGH:
			err = match_int(&args[0], &intarg);
			if (err)
				return err;

			if (intarg & ~SHIFTFS_PASSTHROUGH_ALL) {
				fakeowner_debug("fakeowner_parse_mount_options: EINVAL");
				return -EINVAL;
				}

			sbinfo->passthrough = intarg;
			break;
		case OPT_FAKEOWNER:
			sbinfo->fakeowner = true;
			break;
		default:
			fakeowner_debug("fakeowner_parse_mount_options2: EINVAL");
			return -EINVAL;
		}
	}

	return 0;
}

static void fakeowner_d_release(struct dentry *dentry)
{
	struct dentry *lowerd = dentry->d_fsdata;

	if (lowerd)
		dput(lowerd);
}

static int fakeowner_d_weak_revalidate(struct dentry *dentry,
				       unsigned int flags)
{
	int err = 1;
	struct dentry *lowerd = dentry->d_fsdata;

	if (d_is_negative(lowerd) != d_is_negative(dentry))
		return 0;

	if ((lowerd->d_flags & DCACHE_OP_WEAK_REVALIDATE))
		err = lowerd->d_op->d_weak_revalidate(lowerd, flags);

	if (d_really_is_positive(dentry)) {
		struct inode *inode = d_inode(dentry);
		struct inode *loweri = d_inode(lowerd);

		fakeowner_copyattr(loweri, inode);
	}

	return err;
}

static int fakeowner_d_revalidate(struct dentry *dentry, unsigned int flags)
{
	int err = 1;
	struct dentry *lowerd = dentry->d_fsdata;
	const char *d_name = dentry->d_name.name;
	int changed = d_unhashed(lowerd) ||
		      ((d_is_negative(lowerd) != d_is_negative(dentry)));

	trace_fakeowner_dentry_revalidate(d_name, changed,
					  !!(flags & LOOKUP_RCU));

	if (changed)
		return 0;

	if (flags & LOOKUP_RCU)
		return -ECHILD;

	if ((lowerd->d_flags & DCACHE_OP_REVALIDATE))
		err = lowerd->d_op->d_revalidate(lowerd, flags);

	if (unlikely(debug_uids)) {
		if (dentry && dentry->d_sb && dentry->d_sb->s_user_ns && d_really_is_positive(dentry)) {
			fakeowner_debug("current1 uid %d, dentry uid %d", current_fsuid().val, i_uid_into_vfsuid(&nop_mnt_idmap, d_inode(dentry)).val);
		}
	}

	if (unlikely(debug_uids)) {
		if (d_really_is_positive(lowerd)) {
			fakeowner_debug("lowerd uid %d", i_uid_into_vfsuid(&nop_mnt_idmap, d_inode(lowerd)).val);
		}
	}

	if (d_really_is_positive(dentry)) {
		struct inode *inode = d_inode(dentry);
		struct inode *loweri = d_inode(lowerd);

		fakeowner_copyattr(loweri, inode);
		if (unlikely(debug_uids)) {
			fakeowner_debug("current inode uid %d", inode->i_uid.val);
		}
		// Now that the lower dentry have been validated, virtiofs might still have given us cached attributes.
		// Overwrite them with the current attributes.
		inode->i_uid = current_fsuid();
		inode->i_gid = current_fsgid();
	}

	trace_fakeowner_dentry_revalidate_done(d_name, err,
					       d_really_is_positive(dentry));

	return err;
}

static const struct dentry_operations fakeowner_dentry_ops = {
	.d_release	   = fakeowner_d_release,
	.d_revalidate	   = fakeowner_d_revalidate,
	.d_weak_revalidate = fakeowner_d_weak_revalidate,
};

static const char *fakeowner_get_link(struct dentry *dentry,
				      struct inode *inode,
				      struct delayed_call *done)
{
	const char *p;
	struct dentry *lowerd;

	/* RCU lookup not supported */
	if (!dentry)
		return ERR_PTR(-ECHILD);

	lowerd = dentry->d_fsdata;
	p = vfs_get_link(lowerd, done);

	return p;
}

static int fakeowner_setxattr(struct mnt_idmap *ns,
			      struct dentry *dentry, struct inode *inode,
			      const char *name, const void *value,
			      size_t size, int flags)
{
	struct dentry *lowerd = dentry->d_fsdata;
	int err;

	err = vfs_setxattr(ns, lowerd, name, value, size, flags);

	fakeowner_copyattr(lowerd->d_inode, inode);

	return err;
}

static int fakeowner_xattr_get(const struct xattr_handler *handler,
			       struct dentry *dentry, struct inode *inode,
			       const char *name, void *value, size_t size)
{
	struct dentry *lowerd = dentry->d_fsdata;
	int err;

	trace_fakeowner_xattr_get(dentry->d_name.name, name);

	err = vfs_getxattr(&nop_mnt_idmap, lowerd, name, value, size);

	trace_fakeowner_xattr_get_done(dentry->d_name.name, name, err);

	return err;
}

static ssize_t fakeowner_listxattr(struct dentry *dentry, char *list,
				   size_t size)
{
	struct dentry *lowerd = dentry->d_fsdata;
	ssize_t err;

	trace_fakeowner_listxattr(dentry->d_name.name);

	err = vfs_listxattr(lowerd, list, size);

	trace_fakeowner_listxattr_done(dentry->d_name.name, err);

	return err;
}

static int fakeowner_removexattr(struct mnt_idmap *ns,
			         struct dentry *dentry, const char *name)
{
	struct dentry *lowerd = dentry->d_fsdata;
	int err;

	err = vfs_removexattr(ns, lowerd, name);

	/* update c/mtime */
	fakeowner_copyattr(lowerd->d_inode, d_inode(dentry));

	return err;
}

static int fakeowner_xattr_set(const struct xattr_handler *handler,
			       struct mnt_idmap *ns,
			       struct dentry *dentry, struct inode *inode,
			       const char *name, const void *value, size_t size,
			       int flags)
{
	int err;

	trace_fakeowner_xattr_set(dentry->d_name.name, name, !!value, flags);

	if (!value)
		err = fakeowner_removexattr(ns, dentry, name);
	else
		err = fakeowner_setxattr(ns, dentry, inode, name, value, size,
					 flags);

	trace_fakeowner_xattr_set_done(dentry->d_name.name, name, err);

	return err;
}

static int fakeowner_inode_test(struct inode *inode, void *data)
{
	return inode->i_private == data;
}

static int fakeowner_inode_set(struct inode *inode, void *data)
{
	inode->i_private = data;
	return 0;
}

static int fakeowner_create_object(struct mnt_idmap *ns,
				   struct inode *diri, struct dentry *dentry,
				   umode_t mode, const char *symlink,
				   struct dentry *hardlink, bool excl)
{
	int err;
	void *loweri_iop_ptr = NULL;
	umode_t modei = mode;
	struct super_block *dir_sb = diri->i_sb;
	struct dentry *lowerd_new = dentry->d_fsdata;
	struct inode *inode = NULL, *loweri_dir = diri->i_private;
	const struct inode_operations *loweri_dir_iop = loweri_dir->i_op;
	struct dentry *lowerd_link = NULL;

	fakeowner_debug("name: %s mode: %o", dentry?((char*)dentry->d_name.name):"null dentry", mode);

	if (hardlink) {
		loweri_iop_ptr = loweri_dir_iop->link;
	} else {
		switch (mode & S_IFMT) {
		case S_IFDIR:
			loweri_iop_ptr = loweri_dir_iop->mkdir;
			break;
		case S_IFREG:
			loweri_iop_ptr = loweri_dir_iop->create;
			break;
		case S_IFLNK:
			loweri_iop_ptr = loweri_dir_iop->symlink;
			break;
		case S_IFSOCK:
			/* fall through */
		case S_IFIFO:
			loweri_iop_ptr = loweri_dir_iop->mknod;
			break;
		}
	}
	if (!loweri_iop_ptr) {
		fakeowner_debug("fakeowner_create_object: EINVAL");
		err = -EINVAL;
		goto out_iput;
	}

	inode_lock_nested(loweri_dir, I_MUTEX_PARENT);

	if (!hardlink) {
		inode = new_inode(dir_sb);
		if (!inode) {
			err = -ENOMEM;
			goto out_iput;
		}

		/*
		 * new_inode() will have added the new inode to the super
		 * block's list of inodes. Further below we will call
		 * inode_insert5() Which would perform the same operation again
		 * thereby corrupting the list. To avoid this raise I_CREATING
		 * in i_state which will cause inode_insert5() to skip this
		 * step. I_CREATING will be cleared by d_instantiate_new()
		 * below.
		 */
		spin_lock(&inode->i_lock);
		inode->i_state |= I_CREATING;
		spin_unlock(&inode->i_lock);

		inode_init_owner(ns, inode, diri, mode);
		modei = inode->i_mode;
	}

	if (hardlink) {
		lowerd_link = hardlink->d_fsdata;
		err = vfs_link(lowerd_link, ns, loweri_dir, lowerd_new, NULL);
	} else {
		switch (modei & S_IFMT) {
		case S_IFDIR:
			err = vfs_mkdir(ns, loweri_dir, lowerd_new, modei);
			break;
		case S_IFREG:
			err = vfs_create(ns, loweri_dir, lowerd_new, modei,
					 excl);
			break;
		case S_IFLNK:
			err = vfs_symlink(ns, loweri_dir, lowerd_new, symlink);
			break;
		case S_IFSOCK:
			/* fall through */
		case S_IFIFO:
			fakeowner_debug("Calling vfs_mknod for: %s", lowerd_new->d_name.name);
			fakeowner_debug("modei: %o", modei);
			fakeowner_debug("umask: %o", current->fs->umask);
			err = vfs_mknod(ns, loweri_dir, lowerd_new, modei, 0);
			break;
		default:
		fakeowner_debug("fakeowner_create_owner2: EINVAL");
			err = -EINVAL;
			break;
		}
	}

	if (!err && WARN_ON(!lowerd_new->d_inode))
		err = -EIO;
	if (err)
		goto out_iput;

	if (hardlink) {
		inode = d_inode(hardlink);
		ihold(inode);

		/* copy up times from lower inode */
		fakeowner_copyattr(d_inode(lowerd_link), inode);
		set_nlink(d_inode(hardlink), d_inode(lowerd_link)->i_nlink);
		d_instantiate(dentry, inode);
	} else {
		struct inode *inode_tmp;
		struct inode *loweri_new = d_inode(lowerd_new);

		inode_tmp = inode_insert5(inode, (unsigned long)loweri_new,
					  fakeowner_inode_test,
					  fakeowner_inode_set, loweri_new);
		if (unlikely(inode_tmp != inode)) {
			pr_err_ratelimited("shiftfs: newly created inode found in cache\n");
			iput(inode_tmp);
			fakeowner_debug("fakeowner_create_owner3: EINVAL");
			err = -EINVAL;
			goto out_iput;
		}

		ihold(loweri_new);
		fakeowner_fill_inode(inode, loweri_new->i_ino,
				     loweri_new->i_mode, 0, lowerd_new);
		d_instantiate_new(dentry, inode);
	}

	fakeowner_copyattr(loweri_dir, diri);
	if (loweri_iop_ptr == loweri_dir_iop->mkdir)
		set_nlink(diri, loweri_dir->i_nlink);

	inode = NULL;

out_iput:
	iput(inode);
	inode_unlock(loweri_dir);

	return err;
}

static int fakeowner_create(struct mnt_idmap *ns,
			    struct inode *dir, struct dentry *dentry,
			    umode_t mode,  bool excl)
{
	int err;

	fakeowner_debug("mode: %d", mode);

	mode |= S_IFREG;

	fakeowner_debug("mode2: %d", mode);

	trace_fakeowner_create(mode);

	err = fakeowner_create_object(ns, dir, dentry, mode, NULL, NULL, excl);

	trace_fakeowner_create_done(err);

	return err;
}

static int fakeowner_mkdir(struct mnt_idmap *ns, struct inode *dir,
			   struct dentry *dentry, umode_t mode)
{
	int err;

	fakeowner_debug("mode: %d", mode);

	mode |= S_IFDIR;

	fakeowner_debug("mode2: %d", mode);

	trace_fakeowner_mkdir(mode);
	fakeowner_debug("name: %s mode: %o", dentry?((char*)dentry->d_name.name):"null dentry", mode);

	err = fakeowner_create_object(ns, dir, dentry, mode, NULL, NULL, false);

	trace_fakeowner_mkdir_done(err);

	return err;
}

static int fakeowner_link(struct dentry *hardlink, struct inode *dir,
			  struct dentry *dentry)
{
	int err;

	trace_fakeowner_link(dentry->d_name.name);

	err = fakeowner_create_object(&nop_mnt_idmap, dir, dentry, 0, NULL,
				      hardlink, false);

	trace_fakeowner_link_done(err);

	return err;
}

static int fakeowner_mknod(struct mnt_idmap *ns, struct inode *dir,
			   struct dentry *dentry, umode_t mode, dev_t rdev)
{
	int err;

	trace_fakeowner_mknod(mode);
	fakeowner_debug("name: %s mode: 0o%o", dentry?((char*)dentry->d_name.name):"null dentry", mode);

	if (!S_ISFIFO(mode) && !S_ISSOCK(mode))
		err = -EPERM;
	else
		err = fakeowner_create_object(ns, dir, dentry, mode, NULL, NULL,
					      false);

	trace_fakeowner_mknod_done(err);

	return err;
}

static int fakeowner_symlink(struct mnt_idmap *ns, struct inode *dir,
			     struct dentry *dentry, const char *symlink)
{
	int err;

	trace_fakeowner_symlink(symlink);

	err = fakeowner_create_object(ns, dir, dentry, S_IFLNK, symlink, NULL,
				      false);

	trace_fakeowner_symlink_done(err);

	return err;
}

static int fakeowner_rm(struct inode *dir, struct dentry *dentry, bool rmdir)
{
	struct dentry *lowerd = dentry->d_fsdata;
	struct inode *loweri = dir->i_private;
	struct inode *inode = d_inode(dentry);
	int err;

	dget(lowerd);
	inode_lock_nested(loweri, I_MUTEX_PARENT);
	if (rmdir)
		err = vfs_rmdir(&nop_mnt_idmap, loweri, lowerd);
	else
		err = vfs_unlink(&nop_mnt_idmap, loweri, lowerd, NULL);

	if (!err) {
		d_drop(dentry);

		if (rmdir)
			clear_nlink(inode);
		else
			drop_nlink(inode);
	}
	inode_unlock(loweri);

	fakeowner_copyattr(loweri, dir);
	dput(lowerd);

	return err;
}

static int fakeowner_unlink(struct inode *dir, struct dentry *dentry)
{
	int err;

	trace_fakeowner_unlink(dentry->d_name.name);

	err = fakeowner_rm(dir, dentry, false);

	trace_fakeowner_unlink(dentry->d_name.name);

	return err;
}

static int fakeowner_rmdir(struct inode *dir, struct dentry *dentry)
{
	int err;

	trace_fakeowner_rmdir(dentry->d_name.name);

	err = fakeowner_rm(dir, dentry, true);

	trace_fakeowner_rmdir(dentry->d_name.name);

	return err;
}

static int fakeowner_rename(struct mnt_idmap *ns,
			    struct inode *olddir, struct dentry *old,
			    struct inode *newdir, struct dentry *new,
			    unsigned int flags)
{
	struct dentry *lowerd_dir_old = old->d_parent->d_fsdata,
		      *lowerd_dir_new = new->d_parent->d_fsdata,
		      *lowerd_old = old->d_fsdata, *lowerd_new = new->d_fsdata,
		      *trapd;
	struct inode *loweri_dir_old = lowerd_dir_old->d_inode,
		     *loweri_dir_new = lowerd_dir_new->d_inode;
	struct renamedata rd = {
		.old_mnt_idmap	= ns,
		.old_dir	= loweri_dir_old,
		.old_dentry	= lowerd_old,
		.new_mnt_idmap	= ns,
		.new_dir	= loweri_dir_new,
		.new_dentry	= lowerd_new,
	};
	int err = -EINVAL;

	trace_fakeowner_rename(old->d_name.name, new->d_name.name);

	trapd = lock_rename(lowerd_dir_new, lowerd_dir_old);

	if (trapd == lowerd_old || trapd == lowerd_new)
		goto out_unlock;

	err = vfs_rename(&rd);

	fakeowner_copyattr(loweri_dir_old, olddir);
	fakeowner_copyattr(loweri_dir_new, newdir);

out_unlock:
	unlock_rename(lowerd_dir_new, lowerd_dir_old);

	trace_fakeowner_rename_done(err);

	return err;
}

static inline int open_to_namei_flags(int flag)
{
	if ((flag & O_ACCMODE) == 3)
		flag--;
	return flag;
}

static struct dentry *fakeowner_lookup(struct inode *dir, struct dentry *dentry,
				       unsigned int flags)
{
	struct dentry *new;
	struct inode *newi;
	struct dentry *lowerd = dentry->d_parent->d_fsdata;
	struct inode *inode = NULL, *loweri = lowerd->d_inode;

	trace_fakeowner_lookup(dentry->d_name.name);

	inode_lock(loweri);
	new = lookup_one_len(dentry->d_name.name, lowerd, dentry->d_name.len);
	inode_unlock(loweri);

	if (IS_ERR(new))
		goto done;

	if (flags & LOOKUP_REVAL &&
		new->d_flags & DCACHE_OP_REVALIDATE &&
		new->d_op->d_revalidate(new, flags) == 0) {
		// Force invalidation of the new dentry
		d_invalidate(new);
		dput(new);
		// Try another lookup after invalidation
		inode_lock(loweri);
		new = lookup_one_len(dentry->d_name.name, lowerd, dentry->d_name.len);
		inode_unlock(loweri);
		if (IS_ERR(new))
			goto done;
	}

	dentry->d_fsdata = new;

	newi = new->d_inode;
	if (!newi)
		goto out;

	inode = iget5_locked(dentry->d_sb, (unsigned long)newi,
			     fakeowner_inode_test, fakeowner_inode_set, newi);
	if (!inode) {
		dput(new);
		trace_fakeowner_lookup_done(dentry->d_name.name, -ENOMEM);
		return ERR_PTR(-ENOMEM);
	}
	if (inode->i_state & I_NEW) {
		/*
		 * inode->i_private set by fakeowner_inode_set(), but we still
		 * need to take a reference
		*/
		ihold(newi);
		fakeowner_fill_inode(inode, newi->i_ino, newi->i_mode, 0, new);
		unlock_new_inode(inode);
	}

out:
	new = d_splice_alias(inode, dentry);
done:
	trace_fakeowner_lookup_done(dentry->d_name.name, PTR_ERR(new));

	return new;
}

static int fakeowner_setattr(struct mnt_idmap *ns, struct dentry *dentry,
			     struct iattr *attr);

static int fakeowner_atomic_open(struct inode *dir, struct dentry *dentry, struct file *file,
	unsigned int open_flag, umode_t mode)
{
	struct dentry *const DENTRY_NOT_SET = (void *) -1UL;
	int err = -EOPNOTSUPP;
	struct dentry *lowerdir = dentry->d_parent->d_fsdata;
	struct dentry *new;
	struct dentry *lowerd;
	struct fakeowner_super_info *info = dir->i_sb->s_fs_info;
	struct inode *lowerdiri;
	umode_t filemode = mode;

	trace_fakeowner_atomic_open(dentry->d_name.name, open_flag, mode);
	fakeowner_debug("name: %s mode: %o flag:%x", dentry->d_name.name, mode, open_flag);

	// New is unused but the lookup initializes dentry
	new = fakeowner_lookup(dir, dentry, 0);

	if (IS_ERR(new)) {
		trace_fakeowner_atomic_open_done(PTR_ERR(new));
		return PTR_ERR(new);
	}
	if (new)
		dput(new);
	lowerd = dentry->d_fsdata;
	file->f_path.dentry = DENTRY_NOT_SET;
	file->f_path.mnt = info->mnt;

	if (!(mode & GRPCFUSE_USER_CANT_READ_BIT) || !(mode & GRPCFUSE_USER_CANT_WRITE_BIT)) {
		// Put back the 0400 bit on the underlying file system
		filemode |= GRPCFUSE_USER_CANT_READ_BIT | GRPCFUSE_USER_CANT_WRITE_BIT;
		fakeowner_debug("mode must be corrected: chmod %o xattr %o", filemode, mode);
	}

	lowerdiri = d_inode(lowerdir);
	err = lowerdiri->i_op->atomic_open(lowerdiri, lowerd, file,
				       open_to_namei_flags(open_flag), filemode);

	fakeowner_debug("file creation err: %d", err);
	fakeowner_debug("file dentry: %p", file->f_path.dentry);

	if (!err && file->f_mode & FMODE_OPENED)
		fakeowner_debug("file was opened");

	if (mode != filemode && !err && (open_flag & O_CREAT)) {
		struct iattr attrs;
		// Create an upper inode for the file
		if (d_inode(dentry) == NULL) {
			struct inode *inode_tmp;
			struct inode *upperi = new_inode(dir->i_sb);
			struct inode *loweri;
			if (!upperi) {
				return -ENOMEM;
			}

			/*
			* new_inode() will have added the new inode to the super
			* block's list of inodes. Further below we will call
			* inode_insert5() Which would perform the same operation again
			* thereby corrupting the list. To avoid this raise I_CREATING
			* in i_state which will cause inode_insert5() to skip this
			* step. I_CREATING will be cleared by d_instantiate_new()
			* below.
			*/
			spin_lock(&upperi->i_lock);
			upperi->i_state |= I_CREATING;
			spin_unlock(&upperi->i_lock);

			inode_init_owner(&nop_mnt_idmap, upperi, dir, mode);

			loweri = d_inode(lowerd);

			inode_tmp = inode_insert5(upperi, (unsigned long)loweri,
						fakeowner_inode_test,
						fakeowner_inode_set, loweri);
			if (unlikely(inode_tmp != upperi)) {
				pr_err_ratelimited("shiftfs: newly created inode found in cache\n");
				iput(inode_tmp);
				iput(upperi);
				return -EINVAL;
			}

			ihold(loweri);
			fakeowner_fill_inode(upperi, loweri->i_ino,
						loweri->i_mode, 0, lowerd);
			d_instantiate_new(dentry, upperi);
		}

		// After the lower file system successfully opens the file, set the extended attributes
		attrs.ia_valid = ATTR_UID|ATTR_GID|ATTR_MODE;
		attrs.ia_uid = current_fsuid();
		attrs.ia_gid = current_fsgid();
		attrs.ia_mode = mode & ~current_umask();

		fakeowner_debug("setting attributes: new dentry upper %p %s", dentry, dentry->d_name.name);
		fakeowner_debug("setting attributes: new dentry upper inode %p", d_inode(dentry));
		fakeowner_debug("setting attributes: new dentry lower %p %s", lowerd, lowerd->d_name.name);
		fakeowner_debug("setting attributes: new dentry lower inode %p", d_inode(lowerd));
		err = fakeowner_setattr(&nop_mnt_idmap, dentry, &attrs);
		fakeowner_debug("setting attributes: err %d", err);
		if (err) {
			fakeowner_debug("setattr failed: %d", err);
			return err;
		}
	}


	fakeowner_debug("done: %d", err);
	trace_fakeowner_atomic_open_done(err);

	return err;
}

static int fakeowner_permission(struct mnt_idmap *ns, struct inode *inode,
				int mask)
{
	int err;
	struct inode *loweri = inode->i_private;

	trace_fakeowner_permission(!!(loweri));

	if (!loweri) {
		WARN_ON(!(mask & MAY_NOT_BLOCK));
		return -ECHILD;
	}

	err = inode_permission(ns, loweri, mask);

	trace_fakeowner_permission_done(inode, loweri, mask, err);

	return err;
}

static int fakeowner_fiemap(struct inode *inode,
			    struct fiemap_extent_info *fieinfo, u64 start,
			    u64 len)
{
	int err;
	struct inode *loweri = inode->i_private;

	if (!loweri)
		return -EOPNOTSUPP;

	trace_fakeowner_fiemap(!!loweri->i_op->fiemap);

	if (!loweri->i_op->fiemap)
		return -EOPNOTSUPP;

	if (fieinfo->fi_flags & FIEMAP_FLAG_SYNC)
		filemap_write_and_wait(loweri->i_mapping);
	err = loweri->i_op->fiemap(loweri, fieinfo, start, len);

	trace_fakeowner_fiemap_done(err);

	return err;
}

static int fakeowner_tmpfile(struct mnt_idmap *ns,
			     struct inode *dir, struct file *file,
			     umode_t mode)
{
	int err;
	struct inode *loweri = dir->i_private;

	if (!loweri)
		return -EOPNOTSUPP;

	trace_fakeowner_tmpfile(!!loweri->i_op->tmpfile);

	if (!loweri->i_op->tmpfile)
		return -EOPNOTSUPP;

	err = loweri->i_op->tmpfile(ns, loweri, file, mode);


	trace_fakeowner_tmpfile_done(err);

	return err;
}

static int fakeowner_get_stored_attrs(struct mnt_idmap *ns,
				     struct dentry *dentry, u32 request_mask,
				     struct kstat *stat)
{
	if (request_mask & (STATX_UID | STATX_GID | STATX_MODE)) {
		int err;
		int uid = -1, gid = -1;
		int mode = GRPCFUSE_MODE_INVALID;
		char value[256] = "";

		err = vfs_getxattr(ns, dentry, GRPCFUSE_OWNERSHIP_XATTR_NAME,
				   &value, sizeof(value));
		if (err < 0 && err != -ENODATA && err != -EOPNOTSUPP) {
			return err;
		}

		if (*value) {
			fakeowner_debug("value: %s", value);
			// Override the values from the underlying filesystem
			if ((sscanf(value, GRPCFUSE_OWNERSHIP_MODE_SPRINTF_FORMAT, &uid, &gid, &mode) == 3) ||
				(sscanf(value, GRPCFUSE_OWNERSHIP_SPRINTF_FORMAT, &uid, &gid) == 2)) {
				if ((request_mask & STATX_UID) && (uid >= 0)) {
					stat->uid.val = uid;
				}
				if ((request_mask & STATX_GID) && (gid >= 0)) {
					stat->gid.val = gid;
				}
				fakeowner_debug("mode: %o", mode);
				if ((request_mask & STATX_MODE) && (GRPCFUSE_MODE_ISVALID(mode))) {
					stat->mode = mode & GRPCFUSE_MODE_BITS;
				}
			}
			fakeowner_debug("read: mask %x, uid %d, gid %d, mode %o, return uid %d, gid %d, mode %o",
							request_mask,
							uid, gid, mode,
							stat->uid.val, stat->gid.val, stat->mode);
		}
	}

	return 0;
}

static int fakeowner_setattr(struct mnt_idmap *ns, struct dentry *dentry,
			     struct iattr *attr)
{
	struct dentry *lowerd = dentry->d_fsdata;
	struct inode *loweri = lowerd->d_inode;
	struct iattr newattr;
	struct super_block *sb = dentry->d_sb;
	struct fakeowner_super_info *sbinfo = sb->s_fs_info;
	char value[256];
	int vsize = 0;
	int err;
	struct inode *inode = d_inode(dentry);
	int uid = -1, gid = -1;
	int mode = GRPCFUSE_MODE_INVALID;
	int filetype;

	fakeowner_debug("fakeowner_setattr: entering valid:%x", attr->ia_valid);
	fakeowner_debug("fakeowner_setattr address: %p", fakeowner_setattr);

	filetype = attr->ia_mode & S_IFMT;

	trace_fakeowner_setattr(dentry->d_name.name);

	err = setattr_prepare(ns, dentry, attr);
	if (err) {
		trace_fakeowner_setattr_prepare_fail(inode, loweri,
						     err);
		/*
		 * Intentionally swallow the error. setattr_prepare checks
		 * permissions against the upper (faked) inode, but fakeowner
		 * handles ownership via xattrs on the lower filesystem, so
		 * the VFS-level check is not valid here. Let the lower
		 * filesystem make the real permission decision.
		 */
		err = 0;
	}

	newattr = *attr;
	newattr.ia_uid = shift_kuid(sb->s_user_ns, sbinfo->userns, attr->ia_uid);
	newattr.ia_gid = shift_kgid(sb->s_user_ns, sbinfo->userns, attr->ia_gid);
	fakeowner_debug("before valid=%x/%x mode=%o", attr->ia_valid, newattr.ia_valid, newattr.ia_mode);

	/*
	* mode change is for clearing setuid/setgid bits. Allow lower fs
	* to interpret this in its own way.
	*/
	if (newattr.ia_valid & (ATTR_KILL_SUID|ATTR_KILL_SGID))
		newattr.ia_mode = 0;

	fakeowner_debug("middle valid=%x/%x uid=%d mode=%o", attr->ia_valid, newattr.ia_valid, newattr.ia_uid.val, newattr.ia_mode);

	if (filetype == S_IFSOCK) {
		fakeowner_debug("Socket filename: %s", lowerd->d_name.name);
		fakeowner_debug("Current mode: %o", lowerd->d_inode->i_mode);
		fakeowner_debug("New mode: %o", newattr.ia_mode);

		// Workaround (POS-2165): Return success if the user wants to change the mode to its current value
		if (lowerd->d_inode->i_mode == newattr.ia_mode) {
			trace_fakeowner_setattr_done("mode did not change", err);
			return 0;
		}

		// Workaround (POS-2165): Return success if the user tries to set unix socket permissions to 777
		if ((newattr.ia_mode & 0777) == 0777) {
			trace_fakeowner_setattr_done("allowing postgres", err);
			return 0;
		}
	}

	if (sbinfo->fakeowner && filetype != S_IFSOCK) {
		if (newattr.ia_valid & (ATTR_UID|ATTR_GID|ATTR_MODE)) {

			if ((newattr.ia_valid & (ATTR_UID|ATTR_GID|ATTR_MODE)) != (ATTR_UID|ATTR_GID|ATTR_MODE)) {
				struct kstat stored;
				stored.uid = INVALID_UID;
				stored.gid = INVALID_GID;
				stored.mode = GRPCFUSE_MODE_INVALID;
				err = fakeowner_get_stored_attrs(ns, lowerd, STATX_UID|STATX_GID|STATX_MODE, &stored);
				if (err) {
					fakeowner_debug("fakeowner_get_stored_attrs failed: %d", err);
					trace_fakeowner_setattr_done("set stored attrs", err);
					return err;
				}
				if ((!(newattr.ia_valid & ATTR_UID)) && stored.uid.val >= 0) {
					uid = stored.uid.val;
				}
				if ((!(newattr.ia_valid & ATTR_GID)) && stored.gid.val >= 0) {
					gid = stored.gid.val;
				}
				if ((!(newattr.ia_valid & ATTR_MODE)) && GRPCFUSE_MODE_ISVALID(stored.mode)) {
					mode = stored.mode;
				}
			}

			if (newattr.ia_valid & ATTR_UID) {
				fakeowner_debug("uid bit is set");
				uid = __kuid_val(newattr.ia_uid);
				newattr.ia_valid &= ~ATTR_UID;
			}
			if (newattr.ia_valid & ATTR_GID) {
				fakeowner_debug("gid bit is set");
				gid = __kgid_val(newattr.ia_gid);
				newattr.ia_valid &= ~ATTR_GID;
			}
			if (newattr.ia_valid & ATTR_MODE) {
				fakeowner_debug("mode bit is set");
				mode = newattr.ia_mode & GRPCFUSE_MODE_BITS;
				if (!(newattr.ia_mode & GRPCFUSE_USER_CANT_READ_BIT) || !(newattr.ia_mode & GRPCFUSE_USER_CANT_WRITE_BIT)) {
					// Put back the 0400 bit on the underlying file system
					newattr.ia_mode |= GRPCFUSE_USER_CANT_READ_BIT | GRPCFUSE_USER_CANT_WRITE_BIT;
					fakeowner_debug("mode must be corrected: chmod %o xattr %o", newattr.ia_mode, mode);
//					newattr.ia_valid &= ~ATTR_MODE;
				}
			}

			vsize = snprintf(value, sizeof(value),
						GRPCFUSE_OWNERSHIP_MODE_SPRINTF_FORMAT,
						uid, gid, mode);
			if (vsize >= sizeof(value)-1) {
				fakeowner_debug("fakeowner snprintf failed");
				trace_fakeowner_setattr_done("alloc attr",
									-ENOMEM);
				return -ENOMEM;
			}

			err = vfs_setxattr(ns, lowerd,
						GRPCFUSE_OWNERSHIP_XATTR_NAME, value,
						vsize, 0);
			if (err) {
				fakeowner_debug("fakeowner vfs_setxattr failed: %d", err);
				trace_fakeowner_setattr_done("set attr", err);
				return err;
			}
			fakeowner_debug("stored: %s", value);
		}

		fakeowner_debug("middle 2 valid=%x/%x uid=%d mode=%o", attr->ia_valid, newattr.ia_valid, newattr.ia_uid.val, newattr.ia_mode);
	}

	trace_fakeowner_setattr_grpcfuse(inode, loweri,
						&newattr, attr);

	fakeowner_debug("after valid=%x/%x uid=%d mode=%o", attr->ia_valid, newattr.ia_valid, newattr.ia_uid.val, newattr.ia_mode);

	// Drop the file attribute
	if (newattr.ia_valid & (ATTR_FILE)) {
		newattr.ia_file = NULL;
		newattr.ia_valid &= ~ATTR_FILE;
	}

	// Update the remaining attributes of the lower inode
	inode_lock(loweri);
	err = notify_change(ns, lowerd, &newattr, NULL);
	inode_unlock(loweri);
	fakeowner_debug("fakeowner_setattr: notify_change: %d", err);

	if (err == 0) {
		if (attr->ia_valid & ATTR_UID) // warning : ATTR_UID != STATX_UID
			fakeowner_cache_set_uid(inode, newattr.ia_uid);
		if (attr->ia_valid & ATTR_GID) // warning : ATTR_GID != STATX_GID
			fakeowner_cache_set_gid(inode, newattr.ia_gid);
		if (attr->ia_valid & ATTR_MODE) // warning : ATTR_MODE != STATX_MODE
			fakeowner_cache_set_mode(inode, (newattr.ia_mode & ~GRPCFUSE_MODE_BITS) | (mode & GRPCFUSE_MODE_BITS));
		fakeowner_debug("caching/setting : %x, %d/%d, %d/%d, %o/%o", attr->ia_valid,
			newattr.ia_uid.val, uid, newattr.ia_gid.val, gid,
			(newattr.ia_mode & ~GRPCFUSE_MODE_BITS) | (mode & GRPCFUSE_MODE_BITS), newattr.ia_mode);
	}

	fakeowner_copyattr(loweri, inode);

	if (err)
		trace_fakeowner_setattr_done("notify change", err);
	else
		trace_fakeowner_setattr_done("complete", err);

	return err;
}

static int fakeowner_getattr(struct mnt_idmap *ns,
			     const struct path *path, struct kstat *stat,
			     u32 request_mask, unsigned int query_flags)
{
	struct inode *inode = path->dentry->d_inode;
	struct dentry *lowerd = path->dentry->d_fsdata;
	struct inode *loweri = lowerd->d_inode;
	struct fakeowner_super_info *info = path->dentry->d_sb->s_fs_info;
	struct path newpath = { .mnt = info->mnt, .dentry = lowerd };
	struct user_namespace *from_ns = loweri->i_sb->s_user_ns;
	struct user_namespace *to_ns = inode->i_sb->s_user_ns;
	bool cache_valid_mode = false;
	bool cache_valid_uid  = false;
	bool cache_valid_gid  = false;
	bool need_uid = false;
	bool need_gid = false;
	bool need_mode = false;
	int err;
	int filetype;
	fakeowner_debug("entering");

	trace_fakeowner_getattr(path->dentry->d_name.name);

	cache_valid_mode = fakeowner_cache_is_valid_mode(inode);
	cache_valid_uid = fakeowner_cache_is_valid_uid(inode);
	cache_valid_gid = fakeowner_cache_is_valid_gid(inode);
	need_uid = (request_mask & STATX_UID && !cache_valid_uid);
	need_gid = (request_mask & STATX_GID && !cache_valid_gid);
	need_mode = (request_mask & STATX_MODE && !cache_valid_mode);

	if (query_flags & AT_GETATTR_NOSEC)
		err = vfs_getattr_nosec(&newpath, stat, request_mask, query_flags);
	else
		err = vfs_getattr(&newpath, stat, request_mask, query_flags);

	if (err) {
		fakeowner_debug("fakeowner_getattr: initial vfs_getattr failed: %d", err);
		trace_fakeowner_getattr_done("vfs op failed", err);
		return err;
	}

	stat->uid = current_fsuid();
	stat->gid = current_fsgid();

	filetype = stat->mode & S_IFMT;

	if (info->fakeowner) {
		struct kstat tmpstat;
		tmpstat.mode = GRPCFUSE_MODE_INVALID;
		tmpstat.uid = INVALID_UID;
		tmpstat.gid = INVALID_GID;

		if ((need_uid || need_gid || need_mode) && filetype != S_IFSOCK) {
			err = fakeowner_get_stored_attrs(ns, lowerd, request_mask, &tmpstat);
			if (err) {
				fakeowner_debug("fakeowner_getattr: fakeowner_get_stored_attrs failed: %d", err);
				trace_fakeowner_getattr_done(
					"retrieving grpcfuse ownership uidgid sync failed", err);
				return err;
			}
		} else {
			//need_mode = false;
			tmpstat.mode = stat->mode;
		}

		if (need_mode) {
			if ((GRPCFUSE_MODE_ISVALID(tmpstat.mode))) {
				fakeowner_debug("original mode : %o, store mode: %o", stat->mode, tmpstat.mode);
				stat->mode = (stat->mode & ~GRPCFUSE_MODE_BITS) | (tmpstat.mode & GRPCFUSE_MODE_BITS);
			}
			fakeowner_cache_set_mode(inode, stat->mode);
		}
		if ((request_mask & (STATX_UID|STATX_GID)) && (!cache_valid_uid || !cache_valid_gid)) {
			if (request_mask & STATX_UID) {
				if (uid_valid(tmpstat.uid)) {
					stat->uid = tmpstat.uid;
				}
				fakeowner_cache_set_uid(inode, stat->uid);
			}
			if (request_mask & STATX_GID) {
				if (gid_valid(tmpstat.gid)) {
					stat->gid = tmpstat.gid;
				}
				fakeowner_cache_set_gid(inode, stat->gid);
			}
		}
	}

	if ((request_mask & STATX_UID) && cache_valid_uid)
		fakeowner_cache_get_uid(inode, &stat->uid);
	if ((request_mask & STATX_GID) && cache_valid_gid)
		fakeowner_cache_get_gid(inode, &stat->gid);
	if ((request_mask & STATX_MODE) && cache_valid_mode)
		fakeowner_cache_get_mode(inode, &stat->mode);

	trace_fakeowner_getattr_grpcfuse(inode, loweri, stat);

	fakeowner_debug("before shift: %d:%d:%o", stat->uid, stat->gid, stat->mode);
	/* transform the underlying id */
	stat->uid = shift_kuid(from_ns, to_ns, stat->uid);
	stat->gid = shift_kgid(from_ns, to_ns, stat->gid);

	trace_fakeowner_getattr_done("complete", 0);
	fakeowner_debug("returning: %d:%d:%o", stat->uid, stat->gid, stat->mode);

	return 0;
}

#ifdef CONFIG_SHIFT_FS_POSIX_ACL

static int shift_acl_ids(struct user_namespace *from, struct user_namespace *to,
			 struct posix_acl *acl)
{
	int i;

	for (i = 0; i < acl->a_count; i++) {
		struct posix_acl_entry *e = &acl->a_entries[i];
		switch(e->e_tag) {
		case ACL_USER:
			e->e_uid = shift_kuid(from, to, e->e_uid);
			if (!uid_valid(e->e_uid))
				return -EOVERFLOW;
			break;
		case ACL_GROUP:
			e->e_gid = shift_kgid(from, to, e->e_gid);
			if (!gid_valid(e->e_gid))
				return -EOVERFLOW;
			break;
		}
	}
	return 0;
}

static void shift_acl_xattr_ids(struct user_namespace *from,
				struct user_namespace *to, void *value,
				size_t size)
{
	struct posix_acl_xattr_header *header = value;
	struct posix_acl_xattr_entry *entry = (void *)(header + 1), *end;
	int count;
	kuid_t kuid;
	kgid_t kgid;

	if (!value)
		return;
	if (size < sizeof(struct posix_acl_xattr_header))
		return;
	if (header->a_version != cpu_to_le32(POSIX_ACL_XATTR_VERSION))
		return;

	count = posix_acl_xattr_count(size);
	if (count < 0)
		return;
	if (count == 0)
		return;

	for (end = entry + count; entry != end; entry++) {
		switch(le16_to_cpu(entry->e_tag)) {
		case ACL_USER:
			kuid = make_kuid(from, le32_to_cpu(entry->e_id));
			kuid = shift_kuid(from, to, kuid);
			entry->e_id = cpu_to_le32(from_kuid(from, kuid));
			break;
		case ACL_GROUP:
			kgid = make_kgid(from, le32_to_cpu(entry->e_id));
			kgid = shift_kgid(from, to, kgid);
			entry->e_id = cpu_to_le32(from_kgid(from, kgid));
			break;
		default:
			break;
		}
	}
}

static struct posix_acl *fakeowner_get_acl(struct inode *inode, int type,
					   bool rcu)
{
	struct inode *loweri = inode->i_private;
	struct posix_acl *lower_acl, *acl = NULL;
	struct user_namespace *from_ns = loweri->i_sb->s_user_ns;
	struct user_namespace *to_ns = inode->i_sb->s_user_ns;
	int size;
	int err;

	if (rcu)
		return ERR_PTR(-ECHILD);

	if (!IS_POSIXACL(loweri))
		return NULL;

	lower_acl = get_acl(loweri, type);

	if (lower_acl && !IS_ERR(lower_acl)) {
		/* XXX: export posix_acl_clone? */
		size = sizeof(struct posix_acl) +
		       lower_acl->a_count * sizeof(struct posix_acl_entry);
		acl = kmemdup(lower_acl, size, GFP_KERNEL);
		posix_acl_release(lower_acl);

		if (!acl)
			return ERR_PTR(-ENOMEM);

		refcount_set(&acl->a_refcount, 1);

		err = shift_acl_ids(from_ns, to_ns, acl);
		if (err) {
			kfree(acl);
			return ERR_PTR(err);
		}
	}

	return acl;
}

static int fakeowner_posix_acl_xattr_get(const struct xattr_handler *handler,
					 struct dentry *dentry,
					 struct inode *inode,
					 const char *name, void *buffer,
					 size_t size)
{
	struct inode *loweri = inode->i_private;
	int ret;

	ret = fakeowner_xattr_get(NULL, dentry, inode, handler->name,
				buffer, size);
	if (ret < 0)
		return ret;

	inode_lock(loweri);
	shift_acl_xattr_ids(loweri->i_sb->s_user_ns, inode->i_sb->s_user_ns,
			    buffer, size);
	inode_unlock(loweri);
	return ret;
}

static int fakeowner_posix_acl_xattr_set(const struct xattr_handler *handler,
					 struct mnt_idmap *ns,
					 struct dentry *dentry,
					 struct inode *inode,
					 const char *name, const void *value,
					 size_t size, int flags)
{
	struct inode *loweri = inode->i_private;
	int err;

	if (!IS_POSIXACL(loweri) || !loweri->i_op->set_acl)
		return -EOPNOTSUPP;
	if (handler->flags == ACL_TYPE_DEFAULT && !S_ISDIR(inode->i_mode))
		return value ? -EACCES : 0;
	if (!inode_owner_or_capable(ns, inode))
		return -EPERM;

	if (value) {
		shift_acl_xattr_ids(inode->i_sb->s_user_ns,
				    loweri->i_sb->s_user_ns,
				    (void *)value, size);
		err = fakeowner_setxattr(ns, dentry, inode, handler->name,
					 value, size, flags);
	} else {
		err = fakeowner_removexattr(ns, dentry, handler->name);
	}

	if (!err)
		fakeowner_copyattr(loweri, inode);

	return err;
}

static const struct xattr_handler fakeowner_posix_acl_access_xattr_handler = {
	.name = XATTR_NAME_POSIX_ACL_ACCESS,
	.flags = ACL_TYPE_ACCESS,
	.get = fakeowner_posix_acl_xattr_get,
	.set = fakeowner_posix_acl_xattr_set,
};

static const struct xattr_handler fakeowner_posix_acl_default_xattr_handler = {
	.name = XATTR_NAME_POSIX_ACL_DEFAULT,
	.flags = ACL_TYPE_DEFAULT,
	.get = fakeowner_posix_acl_xattr_get,
	.set = fakeowner_posix_acl_xattr_set,
};

#else /* !CONFIG_SHIFT_FS_POSIX_ACL */

#define fakeowner_get_acl NULL

#endif /* CONFIG_SHIFT_FS_POSIX_ACL */

static const struct inode_operations fakeowner_dir_inode_operations = {
	.lookup		= fakeowner_lookup,
	.atomic_open	= fakeowner_atomic_open,
	.mkdir		= fakeowner_mkdir,
	.symlink	= fakeowner_symlink,
	.unlink		= fakeowner_unlink,
	.rmdir		= fakeowner_rmdir,
	.rename		= fakeowner_rename,
	.link		= fakeowner_link,
	.setattr	= fakeowner_setattr,
	.create		= fakeowner_create,
	.mknod		= fakeowner_mknod,
	.permission	= fakeowner_permission,
	.getattr	= fakeowner_getattr,
	.listxattr	= fakeowner_listxattr,
	.get_acl	= fakeowner_get_acl,
};

static const struct inode_operations fakeowner_file_inode_operations = {
	.fiemap		= fakeowner_fiemap,
	.atomic_open	= fakeowner_atomic_open,
	.getattr	= fakeowner_getattr,
	.get_acl	= fakeowner_get_acl,
	.listxattr	= fakeowner_listxattr,
	.permission	= fakeowner_permission,
	.setattr	= fakeowner_setattr,
	.tmpfile	= fakeowner_tmpfile,
};

static const struct inode_operations fakeowner_special_inode_operations = {
	.getattr	= fakeowner_getattr,
	.get_acl	= fakeowner_get_acl,
	.listxattr	= fakeowner_listxattr,
	.permission	= fakeowner_permission,
	.setattr	= fakeowner_setattr,
};

static const struct inode_operations fakeowner_symlink_inode_operations = {
	.getattr	= fakeowner_getattr,
	.get_link	= fakeowner_get_link,
	.listxattr	= fakeowner_listxattr,
	.setattr	= fakeowner_setattr,
};

struct file *fakeowner_open_realfile(struct file *file,
				     struct inode *realinode)
{
	struct file *realfile;
	/* const struct cred *old_cred; */
	struct inode *inode = file_inode(file);
	struct dentry *lowerd = file->f_path.dentry->d_fsdata;
	struct fakeowner_super_info *info = inode->i_sb->s_fs_info;
	struct path realpath = { .mnt = info->mnt, .dentry = lowerd };

	struct path backingpath;
	// If the filesystem above used a backing file, we need to refer to the real file
	memcpy(&backingpath, &file->f_path, sizeof(backingpath));
	// The file_real_path returns an upper dentry, retrieve the lower dentry
	realpath.dentry = backingpath.dentry->d_fsdata;
	if (!realpath.dentry) {
		return ERR_PTR(-EIO);
	}

	realfile = backing_file_open(&file->f_path, file->f_flags, &realpath,
				       current_cred());

	return realfile;
}

#define SHIFTFS_SETFL_MASK (O_APPEND | O_NONBLOCK | O_NDELAY | O_DIRECT)

int fakeowner_change_flags(struct file *file, unsigned int flags)
{
	struct inode *inode = file_inode(file);
	int err;

	/* if some flag changed that cannot be changed then something's amiss */
	if (WARN_ON((file->f_flags ^ flags) & ~SHIFTFS_SETFL_MASK))
		return -EIO;

	flags &= SHIFTFS_SETFL_MASK;

	if (((flags ^ file->f_flags) & O_APPEND) && IS_APPEND(inode))
		return -EPERM;

	if (flags & O_DIRECT) {
		if (!file->f_mapping->a_ops ||
		    !file->f_mapping->a_ops->direct_IO) {
			fakeowner_debug("fakeowner_change_flags: EINVAL");
			return -EINVAL;
			}
	}

	if (file->f_op->check_flags) {
		err = file->f_op->check_flags(flags);
		if (err)
			return err;
	}

	spin_lock(&file->f_lock);
	file->f_flags = (file->f_flags & ~SHIFTFS_SETFL_MASK) | flags;
	spin_unlock(&file->f_lock);

	return 0;
}

static int fakeowner_open(struct inode *inode, struct file *file)
{
	struct file *realfile;
	int err = 0;

	trace_fakeowner_open(file->f_path.dentry->d_name.name);

	realfile = fakeowner_open_realfile(file, inode->i_private);
	if (IS_ERR(realfile)) {
		err = PTR_ERR(realfile);
		goto done;
	}

	file->private_data = realfile;
	/* For O_DIRECT dentry_open() checks f_mapping->a_ops->direct_IO. */
	file->f_mapping = realfile->f_mapping;

done:
	trace_fakeowner_open_done(err);
	return err;
}

static int fakeowner_dir_open(struct inode *inode, struct file *file)
{
	struct file *realfile;
	struct dentry *lowerd = file->f_path.dentry->d_fsdata;
	struct fakeowner_super_info *info = inode->i_sb->s_fs_info;
	struct path realpath = { .mnt = info->mnt, .dentry = lowerd };
	int err = 0;

	trace_fakeowner_open(file->f_path.dentry->d_name.name);

	realfile = dentry_open(&realpath, file->f_flags | O_NOATIME,
			       current_cred());
	if (IS_ERR(realfile)) {
		err = PTR_ERR(realfile);
		goto done;
	}

	file->private_data = realfile;

done:
	trace_fakeowner_open_done(err);
	return err;
}

static int fakeowner_release(struct inode *inode, struct file *file)
{
	struct file *realfile = file->private_data;

	trace_fakeowner_release(file->f_path.dentry->d_name.name);

	if (realfile)
		fput(realfile);

	return 0;
}

static int fakeowner_dir_release(struct inode *inode, struct file *file)
{
	return fakeowner_release(inode, file);
}

static loff_t fakeowner_dir_llseek(struct file *file, loff_t offset, int whence)
{
	struct file *realfile = file->private_data;
	loff_t ret;

	trace_fakeowner_dir_llseek(file->f_path.dentry->d_name.name);
	ret = vfs_llseek(realfile, offset, whence);
	trace_fakeowner_dir_llseek_done(ret);

	return ret;
}

static loff_t fakeowner_file_llseek(struct file *file, loff_t offset,
				    int whence)
{
	struct inode *realinode = file_inode(file)->i_private;
	loff_t ret;

	trace_fakeowner_llseek(file->f_path.dentry->d_name.name);
	ret = generic_file_llseek_size(file, offset, whence,
				       realinode->i_sb->s_maxbytes,
				       i_size_read(realinode));
	trace_fakeowner_llseek_done(ret);

	return ret;
}

/* XXX: Need to figure out what to to about atime updates, maybe other
 * timestamps too ... ref. ovl_file_accessed() */

static rwf_t fakeowner_iocb_to_rwf(struct kiocb *iocb)
{
	int ifl = iocb->ki_flags;
	rwf_t flags = 0;

	if (ifl & IOCB_NOWAIT)
		flags |= RWF_NOWAIT;
	if (ifl & IOCB_HIPRI)
		flags |= RWF_HIPRI;
	if (ifl & IOCB_DSYNC)
		flags |= RWF_DSYNC;
	if (ifl & IOCB_SYNC)
		flags |= RWF_SYNC;

	return flags;
}

static int fakeowner_real_fdget(const struct file *file, struct fd *lowerfd)
{
	struct file *realfile;

	if (file->f_op->open != fakeowner_open &&
	    file->f_op->open != fakeowner_dir_open) {
			fakeowner_debug("fakeowner_real_fdget: EINVAL");
			return -EINVAL;
		}

	realfile = file->private_data;
	lowerfd->word = (unsigned long)realfile;

	/* Did the flags change since open? */
	if (unlikely(file->f_flags & ~realfile->f_flags))
		return fakeowner_change_flags(realfile, file->f_flags);

	return 0;
}

static ssize_t fakeowner_read_iter(struct kiocb *iocb, struct iov_iter *iter)
{
	struct file *file = iocb->ki_filp;
	struct fd lowerfd;
	ssize_t ret;

	if (!iov_iter_count(iter))
		return 0;

	ret = fakeowner_real_fdget(file, &lowerfd);
	if (ret)
		return ret;

	ret = vfs_iter_read(fd_file(lowerfd), iter, &iocb->ki_pos,
			    fakeowner_iocb_to_rwf(iocb));

	fakeowner_file_accessed(file);

	fdput(lowerfd);
	return ret;
}

static ssize_t fakeowner_write_iter(struct kiocb *iocb, struct iov_iter *iter)
{
	struct file *file = iocb->ki_filp;
	struct inode *inode = file_inode(file);
	struct fd lowerfd;
	ssize_t ret;

	if (!iov_iter_count(iter))
		return 0;

	inode_lock(inode);
	/* Update mode */
	fakeowner_copyattr(inode->i_private, inode);

	ret = fakeowner_real_fdget(file, &lowerfd);
	if (ret)
		goto out_unlock;

	file_start_write(fd_file(lowerfd));
	ret = vfs_iter_write(fd_file(lowerfd), iter, &iocb->ki_pos,
			     fakeowner_iocb_to_rwf(iocb));
	file_end_write(fd_file(lowerfd));

	/* Update size */
	fakeowner_copyattr(inode->i_private, inode);

	fdput(lowerfd);

out_unlock:
	inode_unlock(inode);
	return ret;
}

static int fakeowner_fsync(struct file *file, loff_t start, loff_t end,
			   int datasync)
{
	struct fd lowerfd;
	int ret;

	trace_fakeowner_fsync(file->f_path.dentry->d_name.name);

	ret = fakeowner_real_fdget(file, &lowerfd);
	if (ret)
		goto done;

	ret = vfs_fsync_range(fd_file(lowerfd), start, end, datasync);

	fdput(lowerfd);

done:
	trace_fakeowner_fsync_done(ret);
	return ret;
}

static int fakeowner_mmap(struct file *file, struct vm_area_struct *vma)
{
	struct file *realfile = file->private_data;
	int ret;

	trace_fakeowner_mmap(file->f_path.dentry->d_name.name);

	if (!realfile->f_op->mmap) {
		ret = -ENODEV;
		goto done;
	}

	if (WARN_ON(file != vma->vm_file)) {
		ret = -EIO;
		goto done;
	}

	vma->vm_file = get_file(realfile);
	ret = call_mmap(vma->vm_file, vma);

	fakeowner_file_accessed(file);

	if (ret) {
		/*
		 * Drop refcount from new vm_file value and restore original
		 * vm_file value
		 */
		vma->vm_file = file;
		fput(realfile);
	} else {
		/* Drop refcount from previous vm_file value */
		fput(file);
	}

done:
	trace_fakeowner_mmap_done(ret);
	return ret;
}

static long fakeowner_fallocate(struct file *file, int mode, loff_t offset,
				loff_t len)
{
	struct inode *inode = file_inode(file);
	struct inode *loweri = inode->i_private;
	struct fd lowerfd;
	int ret;

	trace_fakeowner_fallocate(file->f_path.dentry->d_name.name);

	ret = fakeowner_real_fdget(file, &lowerfd);
	if (ret)
		goto done;

	ret = vfs_fallocate(fd_file(lowerfd), mode, offset, len);

	/* Update size */
	fakeowner_copyattr(loweri, inode);

	fdput(lowerfd);

done:
	trace_fakeowner_fallocate_done(ret);
	return ret;
}

static int fakeowner_fadvise(struct file *file, loff_t offset, loff_t len,
			     int advice)
{
	struct fd lowerfd;
	int ret;

	trace_fakeowner_fadvise(file->f_path.dentry->d_name.name);

	ret = fakeowner_real_fdget(file, &lowerfd);
	if (ret)
		goto done;

	ret = vfs_fadvise(fd_file(lowerfd), offset, len, advice);

	fdput(lowerfd);

done:
	trace_fakeowner_fadvise_done(ret);
	return ret;
}

static inline bool is_btrfs_snap_ioctl(int cmd)
{
	if ((cmd == BTRFS_IOC_SNAP_CREATE) || (cmd == BTRFS_IOC_SNAP_CREATE_V2))
		return true;

	return false;
}

static int fakeowner_btrfs_ioctl_fd_restore(int cmd, int fd, void __user *arg,
					    struct btrfs_ioctl_vol_args *v1,
					    struct btrfs_ioctl_vol_args_v2 *v2)
{
	int ret;

	if (!is_btrfs_snap_ioctl(cmd))
		return 0;

	if (cmd == BTRFS_IOC_SNAP_CREATE)
		ret = copy_to_user(arg, v1, sizeof(*v1));
	else
		ret = copy_to_user(arg, v2, sizeof(*v2));

	close_fd(fd);
	kfree(v1);
	kfree(v2);

	return ret ? -EFAULT: 0;
}

static int fakeowner_btrfs_ioctl_fd_replace(int cmd, void __user *arg,
					    struct btrfs_ioctl_vol_args **b1,
					    struct btrfs_ioctl_vol_args_v2 **b2,
					    int *newfd)
{
	int oldfd, ret;
	struct fd src;
	struct fd lfd = EMPTY_FD;
	struct btrfs_ioctl_vol_args *v1 = NULL;
	struct btrfs_ioctl_vol_args_v2 *v2 = NULL;

	*b1 = NULL;
	*b2 = NULL;

	if (!is_btrfs_snap_ioctl(cmd))
		return 0;

	if (cmd == BTRFS_IOC_SNAP_CREATE) {
		v1 = memdup_user(arg, sizeof(*v1));
		if (IS_ERR(v1))
			return PTR_ERR(v1);
		oldfd = v1->fd;
	} else {
		v2 = memdup_user(arg, sizeof(*v2));
		if (IS_ERR(v2))
			return PTR_ERR(v2);
		oldfd = v2->fd;
	}

	src = fdget(oldfd);
	if (!fd_file(src)) {
		ret = -EINVAL;
		goto err_free;
	}

	ret = fakeowner_real_fdget(fd_file(src), &lfd);
	if (ret) {
		fdput(src);
		goto err_free;
	}

	/*
	 * fakeowner_real_fdget() does not take a reference to fd_file(lfd), so
	 * take a reference here to offset the one which will be put by
	 * close_fd(), and make sure that reference is put on fdput(lfd).
	 */
	get_file(fd_file(lfd));
	lfd.word |= FDPUT_FPUT;
	fdput(src);

	*newfd = get_unused_fd_flags(fd_file(lfd)->f_flags);
	if (*newfd < 0) {
		fdput(lfd);
		ret = *newfd;
		goto err_free;
	}

	fd_install(*newfd, fd_file(lfd));

	if (cmd == BTRFS_IOC_SNAP_CREATE) {
		v1->fd = *newfd;
		ret = copy_to_user(arg, v1, sizeof(*v1));
		v1->fd = oldfd;
	} else {
		v2->fd = *newfd;
		ret = copy_to_user(arg, v2, sizeof(*v2));
		v2->fd = oldfd;
	}

	if (!ret) {
		*b1 = v1;
		*b2 = v2;
	} else {
		fakeowner_btrfs_ioctl_fd_restore(cmd, *newfd, arg, v1, v2);
		ret = -EFAULT;
	}

	return ret;

err_free:
	kfree(v1);
	kfree(v2);

	return ret;
}

static long fakeowner_real_ioctl(struct file *file, unsigned int cmd,
				 unsigned long arg)
{
	struct fd lowerfd;
	int newfd = -EBADF;
	long err = 0, ret = 0;
	void __user *argp = (void __user *)arg;
	struct btrfs_ioctl_vol_args *btrfs_v1 = NULL;
	struct btrfs_ioctl_vol_args_v2 *btrfs_v2 = NULL;

	ret = fakeowner_btrfs_ioctl_fd_replace(cmd, argp, &btrfs_v1, &btrfs_v2,
					     &newfd);
	if (ret < 0)
		return ret;

	ret = fakeowner_real_fdget(file, &lowerfd);
	if (ret)
		goto out_restore;

	ret = vfs_ioctl(fd_file(lowerfd), cmd, arg);

	fakeowner_copyattr(file_inode(fd_file(lowerfd)), file_inode(file));
	fakeowner_copyflags(file_inode(fd_file(lowerfd)), file_inode(file));

	fdput(lowerfd);

out_restore:
	err = fakeowner_btrfs_ioctl_fd_restore(cmd, newfd, argp,
					     btrfs_v1, btrfs_v2);
	if (!ret)
		ret = err;

	return ret;
}

static bool in_ioctl_whitelist(int flag, unsigned long arg)
{
	void __user *argp = (void __user *)arg;
	u64 flags = 0;

	switch (flag) {
	case BTRFS_IOC_FS_INFO:
		return true;
	case BTRFS_IOC_SNAP_CREATE:
		return true;
	case BTRFS_IOC_SNAP_CREATE_V2:
		return true;
	case BTRFS_IOC_SUBVOL_CREATE:
		return true;
	case BTRFS_IOC_SUBVOL_CREATE_V2:
		return true;
	case BTRFS_IOC_SUBVOL_GETFLAGS:
		return true;
	case BTRFS_IOC_SUBVOL_SETFLAGS:
		if (copy_from_user(&flags, argp, sizeof(flags)))
			return false;

		if (flags & ~BTRFS_SUBVOL_RDONLY)
			return false;

		return true;
	case BTRFS_IOC_SNAP_DESTROY:
		return true;
	}

	return false;
}

static long fakeowner_ioctl(struct file *file, unsigned int cmd,
			    unsigned long arg)
{
	switch (cmd) {
	case FS_IOC_GETVERSION:
		/* fall through */
	case FS_IOC_GETFLAGS:
		/* fall through */
	case FS_IOC_SETFLAGS:
		break;
	default:
		if (!in_ioctl_whitelist(cmd, arg) ||
		    !fakeowner_passthrough_ioctls(
					  file->f_path.dentry->d_sb->s_fs_info))
			return -ENOTTY;
	}

	return fakeowner_real_ioctl(file, cmd, arg);
}

static long fakeowner_compat_ioctl(struct file *file, unsigned int cmd,
				   unsigned long arg)
{
	switch (cmd) {
	case FS_IOC32_GETVERSION:
		/* fall through */
	case FS_IOC32_GETFLAGS:
		/* fall through */
	case FS_IOC32_SETFLAGS:
		break;
	default:
		if (!in_ioctl_whitelist(cmd, arg) ||
		    !fakeowner_passthrough_ioctls(
					  file->f_path.dentry->d_sb->s_fs_info))
			return -ENOIOCTLCMD;
	}

	return fakeowner_real_ioctl(file, cmd, arg);
}

enum fakeowner_copyop {
	SHIFTFS_COPY,
	SHIFTFS_CLONE,
	SHIFTFS_DEDUPE,
};

static ssize_t fakeowner_copyfile(struct file *file_in, loff_t pos_in,
				  struct file *file_out, loff_t pos_out,
				  u64 len, unsigned int flags,
				  enum fakeowner_copyop op)
{
	ssize_t ret;
	struct fd real_in, real_out;
	struct inode *inode_out = file_inode(file_out);
	struct inode *loweri = inode_out->i_private;

	ret = fakeowner_real_fdget(file_out, &real_out);
	if (ret)
		return ret;

	ret = fakeowner_real_fdget(file_in, &real_in);
	if (ret) {
		fdput(real_out);
		return ret;
	}

	switch (op) {
	case SHIFTFS_COPY:
		ret = vfs_copy_file_range(fd_file(real_in), pos_in, fd_file(real_out),
					  pos_out, len, flags);
		break;

	case SHIFTFS_CLONE:
		ret = vfs_clone_file_range(fd_file(real_in), pos_in, fd_file(real_out),
					   pos_out, len, flags);
		break;

	case SHIFTFS_DEDUPE:
		ret = vfs_dedupe_file_range_one(fd_file(real_in), pos_in,
						fd_file(real_out), pos_out, len,
						flags);
		break;
	}

	/* Update size */
	fakeowner_copyattr(loweri, inode_out);

	fdput(real_in);
	fdput(real_out);

	return ret;
}

static ssize_t fakeowner_copy_file_range(struct file *file_in, loff_t pos_in,
					 struct file *file_out, loff_t pos_out,
					 size_t len, unsigned int flags)
{
	return fakeowner_copyfile(file_in, pos_in, file_out, pos_out, len,
				  flags, SHIFTFS_COPY);
}

static loff_t fakeowner_remap_file_range(struct file *file_in, loff_t pos_in,
					 struct file *file_out, loff_t pos_out,
					 loff_t len, unsigned int remap_flags)
{
	enum fakeowner_copyop op;
	loff_t ret;

	trace_fakeowner_remap_file_range(file_in->f_path.dentry->d_name.name);

	if (remap_flags & ~(REMAP_FILE_DEDUP | REMAP_FILE_ADVISORY)) {
		fakeowner_debug("fakeowner_remap_file_range: EINVAL");
		return -EINVAL;
		}

	if (remap_flags & REMAP_FILE_DEDUP)
		op = SHIFTFS_DEDUPE;
	else
		op = SHIFTFS_CLONE;

	ret = fakeowner_copyfile(file_in, pos_in, file_out, pos_out, len,
				 remap_flags, op);

	trace_fakeowner_remap_file_range_done(ret);

	return ret;
}

static int fakeowner_iterate_shared(struct file *file, struct dir_context *ctx)
{
	int err = -ENOTDIR;
	struct file *realfile = file->private_data;

	trace_fakeowner_iterate_shared(file->f_path.dentry->d_name.name);
	err = iterate_dir(realfile, ctx);
	trace_fakeowner_iterate_shared_done(err);

	return err;
}

static ssize_t fakeowner_splice_read(struct file *file, loff_t *ppos,
			       struct pipe_inode_info *pipe, size_t len,
			       unsigned int flags)
{
	struct fd lowerfd;
	ssize_t ret;

	ret = fakeowner_real_fdget(file, &lowerfd);
	if (ret)
		return ret;

	ret = vfs_splice_read(fd_file(lowerfd), ppos, pipe, len, flags);
	fakeowner_file_accessed(file);

	fdput(lowerfd);
	return ret;
}

const struct file_operations fakeowner_file_operations = {
	.open			= fakeowner_open,
	.release		= fakeowner_release,
	.llseek			= fakeowner_file_llseek,
	.read_iter		= fakeowner_read_iter,
	.write_iter		= fakeowner_write_iter,
	.fsync			= fakeowner_fsync,
	.mmap			= fakeowner_mmap,
	.fallocate		= fakeowner_fallocate,
	.fadvise		= fakeowner_fadvise,
	.unlocked_ioctl		= fakeowner_ioctl,
	.compat_ioctl		= fakeowner_compat_ioctl,
	.copy_file_range	= fakeowner_copy_file_range,
	.remap_file_range	= fakeowner_remap_file_range,
	.splice_read		= fakeowner_splice_read,
	.splice_write		= iter_file_splice_write,
};

const struct file_operations fakeowner_dir_operations = {
	.open			= fakeowner_dir_open,
	.release		= fakeowner_dir_release,
	.compat_ioctl		= fakeowner_compat_ioctl,
	.fsync			= fakeowner_fsync,
	.iterate_shared		= fakeowner_iterate_shared,
	.llseek			= fakeowner_dir_llseek,
	.read			= generic_read_dir,
	.unlocked_ioctl		= fakeowner_ioctl,
};

static const struct address_space_operations fakeowner_aops = {
	/* For O_DIRECT dentry_open() checks f_mapping->a_ops->direct_IO */
	.direct_IO	= noop_direct_IO,
};

// Fills an upper inode from a lower inode and a lower dentry
static void fakeowner_fill_inode(struct inode *inode, unsigned long ino,
				 umode_t mode, dev_t dev, struct dentry *dentry)
{
	struct inode *loweri;

	inode->i_ino = ino;
	inode->i_flags |= S_NOCMTIME;

	mode &= S_IFMT;
	inode->i_mode = mode;
	fakeowner_debug("i_ino: %ld, i_mode: %06ho", inode->i_ino, inode->i_mode);
	switch (mode & S_IFMT) {
	case S_IFDIR:
		inode->i_op = &fakeowner_dir_inode_operations;
		inode->i_fop = &fakeowner_dir_operations;
		break;
	case S_IFLNK:
		inode->i_op = &fakeowner_symlink_inode_operations;
		break;
	case S_IFREG:
		inode->i_op = &fakeowner_file_inode_operations;
		inode->i_fop = &fakeowner_file_operations;
		inode->i_mapping->a_ops = &fakeowner_aops;
		break;
	default:
		inode->i_op = &fakeowner_special_inode_operations;
		init_special_inode(inode, mode, dev);
		break;
	}

	if (!dentry)
		return;

	loweri = dentry->d_inode;
	if (!loweri->i_op->get_link)
		inode->i_opflags |= IOP_NOFOLLOW;

	fakeowner_copyattr(loweri, inode);
	fakeowner_debug("copy attr i_ino: %ld, i_mode: %06ho", inode->i_ino,
			inode->i_mode);
	fakeowner_copyflags(loweri, inode);
	fakeowner_debug("copyflags i_ino: %ld, i_mode: %06ho", inode->i_ino,
			inode->i_mode);
	set_nlink(inode, loweri->i_nlink);
	fakeowner_debug("set nlink i_ino: %ld, i_mode: %06ho", inode->i_ino,
			inode->i_mode);
}

static int fakeowner_show_options(struct seq_file *m, struct dentry *dentry)
{
	struct super_block *sb = dentry->d_sb;
	struct fakeowner_super_info *sbinfo = sb->s_fs_info;

	if (sbinfo->mark)
		seq_show_option(m, "mark", NULL);

	if (sbinfo->passthrough)
		seq_printf(m, ",passthrough=%u", sbinfo->passthrough);

	if (sbinfo->fakeowner)
		seq_show_option(m, "fakeowner", NULL);

	return 0;
}

static int fakeowner_statfs(struct dentry *dentry, struct kstatfs *buf)
{
	struct super_block *sb = dentry->d_sb;
	struct fakeowner_super_info *sbinfo = sb->s_fs_info;
	struct dentry *root = sb->s_root;
	struct dentry *realroot = root->d_fsdata;
	struct path realpath = { .mnt = sbinfo->mnt, .dentry = realroot };
	int err;

	fakeowner_debug("fakeowner_statfs: call to vfs_statfs");
	err = vfs_statfs(&realpath, buf);
	if (err) {
		fakeowner_debug("fakeowner_statfs: vfs_statfs ERROR: %d", err);
		return err;
	}

	fakeowner_debug("fakeowner_statfs: before fakeowner_passthrough_statfs");
	if (!fakeowner_passthrough_statfs(sbinfo)) {
		buf->f_type = sb->s_magic;
	}
	fakeowner_debug("fakeowner_statfs: after fakeowner_passthrough_statfs");

	return 0;
}

static struct inode *fakeowner_alloc_inode(struct super_block *sb)
{
	struct fakeowner_inode *fi;

	fi = kmem_cache_alloc(fakeowner_inode_cachep, GFP_KERNEL);
	if (!fi)
		return NULL;

	fi->uid_time = 0;
	fi->uid = INVALID_UID;
	fi->gid_time = 0;
	fi->gid = INVALID_GID;
	fi->mode_time = 0;
	fi->mode = GRPCFUSE_MODE_INVALID;

	return &fi->inode;
}

static void fakeowner_free_inode(struct inode *inode)
{
	struct fakeowner_inode *fi = get_fakeowner_inode(inode);

	kmem_cache_free(fakeowner_inode_cachep, fi);
}

static void fakeowner_evict_inode(struct inode *inode)
{
	struct inode *loweri = inode->i_private;

	clear_inode(inode);

	if (loweri)
		iput(loweri);
}


extern void fuse_invalidate_attr(struct inode *inode);
extern void fuse_invalidate_ewb_cache_mask(struct inode *inode);
extern void fuse_invalidate_entry_cache(struct dentry *dentry);

void fakeowner_invalidate_attr(struct dentry *dentry, s64 size) {
	struct dentry *lowerd;
	struct inode *inode, *loweri;

	if (!dentry || !dentry->d_sb)
		return;

	inode = d_inode(dentry);

	if (dentry->d_sb->s_magic == FUSE_SUPER_MAGIC) {
		if (inode) {
			inode_lock(inode);
			fuse_invalidate_attr(inode);
			fuse_invalidate_entry_cache(dentry);
			fuse_invalidate_ewb_cache_mask(inode);
			if (size >= 0) {
				i_size_write(inode, size);
			}
			inode_unlock(inode);
		}
		// Do not call fuse_invalidate_ewb_cache_mask(loweri);
		return;
	}

	if (dentry->d_sb->s_magic != FAKEOWNER_MAGIC)
		return;

	fakeowner_debug("dentry name %s", dentry->d_name.name);

	lowerd = dentry->d_fsdata;
	loweri = d_inode(lowerd);

	// Invalidate fakeowner cache
	inode_lock(inode);
	/*
	Do not invalidate UID and GID because it can't be done by the host
	fakeowner_cache_clear_uid(inode);
	fakeowner_cache_clear_gid(inode);
	*/
	fakeowner_cache_clear_mode(inode);

	// Invalidate fuse cache too
	if (loweri) {
		inode_lock(loweri);
		fuse_invalidate_entry_cache(lowerd);
		fuse_invalidate_attr(loweri);
		fuse_invalidate_ewb_cache_mask(loweri);
		if (size >= 0) {
			i_size_write(loweri, size); // DO NOT call fuse_size_write
			// Also refresh the upper inode
			i_size_write(inode, size);
		}
		inode_unlock(loweri);
	}
	inode_unlock(inode);
}
EXPORT_SYMBOL(fakeowner_invalidate_attr);

extern void fuse_invalidate_entry(struct dentry *dentry);

void fakeowner_invalidate_entry(struct dentry *dentry) {
	struct dentry *lowerd;

	if (!dentry || !dentry->d_sb)
		return;

	if (dentry->d_sb->s_magic == FUSE_SUPER_MAGIC) {
		d_invalidate(dentry);
		return;
	}

	if (dentry->d_sb->s_magic != FAKEOWNER_MAGIC)
		return;

	fakeowner_debug("dentry name %s", dentry->d_name.name);

	d_invalidate(dentry);

	// Invalidate fuse cache too
	lowerd = dentry->d_fsdata;
	if (lowerd)
		fuse_invalidate_entry(lowerd);
}
EXPORT_SYMBOL(fakeowner_invalidate_entry);

extern int invalidate_inode_pages2_range(struct address_space *mapping, pgoff_t start, pgoff_t end);

void fakeowner_invalidate_mappings(struct dentry *dentry) {
	struct dentry *lowerd;

	if (!dentry || !dentry->d_sb)
		return;

	if (dentry->d_sb->s_magic == FUSE_SUPER_MAGIC && dentry->d_inode) {
		invalidate_inode_pages2_range(dentry->d_inode->i_mapping, 0, -1);
		return;
	}

	if (dentry->d_sb->s_magic != FAKEOWNER_MAGIC)
		return;

	lowerd = dentry->d_fsdata;
	if (!lowerd)
		return;

	invalidate_inode_pages2_range(dentry->d_inode->i_mapping, 0, -1);
	invalidate_inode_pages2_range(lowerd->d_inode->i_mapping, 0, -1);
}
EXPORT_SYMBOL(fakeowner_invalidate_mappings);

static void fakeowner_put_super(struct super_block *sb)
{
	struct fakeowner_super_info *sbinfo = sb->s_fs_info;

	if (sbinfo) {
		mntput(sbinfo->mnt);
		kfree(sbinfo);
	}
}

static const struct xattr_handler fakeowner_xattr_handler = {
	.prefix = "",
	.get    = fakeowner_xattr_get,
	.set    = fakeowner_xattr_set,
};

const struct xattr_handler *fakeowner_xattr_handlers[] = {
#ifdef CONFIG_SHIFT_FS_POSIX_ACL
	&fakeowner_posix_acl_access_xattr_handler,
	&fakeowner_posix_acl_default_xattr_handler,
#endif
	&fakeowner_xattr_handler,
	NULL
};

static inline bool passthrough_is_subset(int old_flags, int new_flags)
{
	if ((new_flags & old_flags) != new_flags)
		return false;

	return true;
}

static int fakeowner_super_check_flags(unsigned long old_flags,
				       unsigned long new_flags)
{
	if ((old_flags & SB_RDONLY) && !(new_flags & SB_RDONLY))
		return -EPERM;

	if ((old_flags & SB_NOSUID) && !(new_flags & SB_NOSUID))
		return -EPERM;

	if ((old_flags & SB_NODEV) && !(new_flags & SB_NODEV))
		return -EPERM;

	if ((old_flags & SB_NOEXEC) && !(new_flags & SB_NOEXEC))
		return -EPERM;

	if ((old_flags & SB_NOATIME) && !(new_flags & SB_NOATIME))
		return -EPERM;

	if ((old_flags & SB_NODIRATIME) && !(new_flags & SB_NODIRATIME))
		return -EPERM;

	if (!(old_flags & SB_POSIXACL) && (new_flags & SB_POSIXACL))
		return -EPERM;

	return 0;
}

static int fakeowner_remount(struct super_block *sb, int *flags, char *data)
{
	int err;
	struct fakeowner_super_info new = {};
	struct fakeowner_super_info *info = sb->s_fs_info;

	err = fakeowner_parse_mount_options(&new, data);
	if (err)
		return err;

	err = fakeowner_super_check_flags(sb->s_flags, *flags);
	if (err)
		return err;

	/* Mark mount option cannot be changed. */
	if (info->mark || (info->mark != new.mark))
		return -EPERM;

	if (info->passthrough != new.passthrough) {
		/* Don't allow exceeding passthrough options of mark mount. */
		if (!passthrough_is_subset(info->passthrough_mark,
					   info->passthrough))
			return -EPERM;

		info->passthrough = new.passthrough;
	}

	return 0;
}

static const struct super_operations fakeowner_super_ops = {
	.put_super	= fakeowner_put_super,
	.show_options	= fakeowner_show_options,
	.statfs		= fakeowner_statfs,
	.remount_fs	= fakeowner_remount,
	.evict_inode	= fakeowner_evict_inode,
	.alloc_inode    = fakeowner_alloc_inode,
	.free_inode     = fakeowner_free_inode,
	.drop_inode	= generic_delete_inode,
};

struct fakeowner_data {
	void *data;
	const char *path;
};

static void fakeowner_super_force_flags(struct super_block *sb,
					unsigned long lower_flags)
{
	sb->s_flags |= lower_flags & (SB_RDONLY | SB_NOSUID | SB_NODEV |
				      SB_NOEXEC | SB_NOATIME | SB_NODIRATIME);

	if (!(lower_flags & SB_POSIXACL))
		sb->s_flags &= ~SB_POSIXACL;
}

#ifdef FSNOTIFY_HANDLE_EVENT
static int fakeowner_handle_event(struct fsnotify_group *group, u32 mask,
				  const void *data, int data_type,
				  struct inode *dir,
				  const struct qstr *file_name, u32 cookie,
				  struct fsnotify_iter_info *iter_info)
{
	// struct dentry *dentry;

	trace_fakeowner_handle_event(dir, file_name, mask);

	if (mask & FS_DELETE) {
		/*
		// Force revalidate of that dentry
		dentry = lookup_one_len(file_name->name, dir, file_name->len);
		if (dentry && dentry->d_op && dentry->d_op->d_revalidate) {
			dentry->d_op->d_revalidate(dentry, DCACHE_OP_REVALIDATE);
		}*/
//		void shrink_dcache_parent(struct dentry *parent)

	}
	if (mask & FS_CREATE) {
	}
	if (mask & FS_MODIFY) {
	}
	if (mask & FS_ATTRIB) {
	}

//	fsnotify_change(path.dentry, ATTR_MTIME);

	trace_fakeowner_handle_event_done(0);
	return 0;
}

static const struct fsnotify_ops fakeowner_fsnotify_ops = {
	.handle_event = fakeowner_handle_event,
};
#endif

static int fakeowner_fill_super(struct super_block *sb, void *raw_data,
				int silent)
{
	int err;
	struct path path = {};
	struct fakeowner_super_info *sbinfo_mp;
	char *name = NULL;
	struct inode *inode = NULL;
	struct dentry *dentry = NULL;
	struct fakeowner_data *data = raw_data;
	struct fakeowner_super_info *sbinfo = NULL;

	if (!data->path) {
		fakeowner_debug("fakeowner_fill_super: EINVAL");
		return -EINVAL;
		}

	sb->s_fs_info = kzalloc(sizeof(*sbinfo), GFP_KERNEL);
	if (!sb->s_fs_info)
		return -ENOMEM;
	sbinfo = sb->s_fs_info;

	err = fakeowner_parse_mount_options(sbinfo, data->data);
	if (err)
		return err;

	/* to mount a mark, must be userns admin */
	if (!sbinfo->mark && !ns_capable(current_user_ns(), CAP_SYS_ADMIN))
		return -EPERM;

	name = kstrdup(data->path, GFP_KERNEL);
	if (!name)
		return -ENOMEM;

	err = kern_path(name, LOOKUP_FOLLOW, &path);
	if (err)
		goto out_free_name;

	if (!S_ISDIR(path.dentry->d_inode->i_mode)) {
		err = -ENOTDIR;
		goto out_put_path;
	}

	sb->s_flags |= SB_POSIXACL;

	fakeowner_debug("mounting on top of path.dentry->d_sb=%p",
		       path.dentry->d_sb);

	if (sbinfo->mark) {
		struct super_block *lower_sb = path.mnt->mnt_sb;

		fakeowner_debug("marking a mount");

		/* to mark a mount point, must root wrt lower s_user_ns */
		if (!ns_capable(lower_sb->s_user_ns, CAP_SYS_ADMIN)) {
			err = -EPERM;
			goto out_put_path;
		}

		/*
		 * this part is visible unshifted, so make sure no
		 * executables that could be used to give suid
		 * privileges
		 */
		sb->s_iflags = SB_I_NOEXEC;

		fakeowner_super_force_flags(sb, lower_sb->s_flags);

		/*
		 * Handle nesting of shiftfs mounts by referring this mark
		 * mount back to the original mark mount. This is more
		 * efficient and alleviates concerns about stack depth.
		 */
		if (lower_sb->s_magic == FAKEOWNER_MAGIC) {
			fakeowner_debug("marked lower is fakeowner");

			sbinfo_mp = lower_sb->s_fs_info;

			/* Doesn't make sense to mark a mark mount */
			if (sbinfo_mp->mark) {
				fakeowner_debug("fakeowner_fill_super2: EINVAL");
				err = -EINVAL;
				goto out_put_path;
			}

			if (!passthrough_is_subset(sbinfo_mp->passthrough,
						   sbinfo->passthrough)) {
				err = -EPERM;
				goto out_put_path;
			}

			sbinfo->mnt = mntget(sbinfo_mp->mnt);
			dentry = dget(path.dentry->d_fsdata);
			/*
			 * Copy up the passthrough mount options from the
			 * parent mark mountpoint.
			 */
			sbinfo->passthrough_mark = sbinfo_mp->passthrough_mark;
		} else {
			fakeowner_debug("marked lower is not fakeowner");

			sbinfo->mnt = mntget(path.mnt);
			dentry = dget(path.dentry);

			/*
			 * For a new mark passthrough_mark and passthrough
			 * are identical.
			 */
			sbinfo->passthrough_mark = sbinfo->passthrough;
		}
	} else {
		/*
		 * This leg executes if we're admin capable in the namespace,
		 * so be very careful.
		 */
		err = -EPERM;
		if (path.dentry->d_sb->s_magic != FAKEOWNER_MAGIC)
			goto out_put_path;

		sbinfo_mp = path.dentry->d_sb->s_fs_info;
		if (!sbinfo_mp->mark)
			goto out_put_path;

		if (!passthrough_is_subset(sbinfo_mp->passthrough,
					   sbinfo->passthrough))
			goto out_put_path;

		sbinfo->mnt = mntget(sbinfo_mp->mnt);
		dentry = dget(path.dentry->d_fsdata);
		/*
		 * Copy up passthrough settings from mark mountpoint so we can
		 * verify when the overlay wants to remount with different
		 * passthrough settings.
		 */
		sbinfo->passthrough_mark = sbinfo_mp->passthrough;
		fakeowner_super_force_flags(sb, path.mnt->mnt_sb->s_flags);
	}

	sb->s_stack_depth = dentry->d_sb->s_stack_depth + 1;
	if (sb->s_stack_depth > FILESYSTEM_MAX_STACK_DEPTH) {
		fakeowner_debug("shiftfs: maximum stacking depth exceeded");
		fakeowner_debug("fakeowner_fill_super3: EINVAL");
		err = -EINVAL;
		goto out_put_path;
	}

	sb->s_magic = FAKEOWNER_MAGIC;
	sb->s_maxbytes = MAX_LFS_FILESIZE;
	sb->s_op = &fakeowner_super_ops;
	sb->s_xattr = fakeowner_xattr_handlers;
	sb->s_d_op = &fakeowner_dentry_ops;

	inode = new_inode(sb);
	if (!inode) {
		err = -ENOMEM;
		goto out_put_path;
	}

	fakeowner_fill_inode(inode, dentry->d_inode->i_ino, S_IFDIR, 0, dentry);

	ihold(dentry->d_inode);
	inode->i_private = dentry->d_inode;

	sb->s_root = d_make_root(inode);
	if (!sb->s_root) {
		err = -ENOMEM;
		goto out_put_path;
	}

	err = -ENOMEM;
	sbinfo->fsn_mark = kmem_cache_alloc(fakeowner_kmemcache, GFP_KERNEL);
	if (!sbinfo->fsn_mark) {
		fakeowner_err("Failed to allocate fsn mark");
		goto out_put_path;
	}

#ifdef FSNOTIFY_HANDLE_EVENT
	sbinfo->group = fsnotify_alloc_group(&fakeowner_fsnotify_ops);
	if (!sbinfo->group) {
		fakeowner_err("Failed to allocate group");
		goto out_put_path;
	}

	fsnotify_init_mark(sbinfo->fsn_mark, sbinfo->group);
	sbinfo->fsn_mark->mask = ALL_FSNOTIFY_DIRENT_EVENTS |
				 FS_EVENTS_POSS_TO_PARENT |
				 FS_EVENT_ON_CHILD;

	if (sbinfo->mnt) {
		fakeowner_debug("fsnotify subscription for sb=%p sbinfo=%p",
			 path.dentry->d_sb, sbinfo->mnt->mnt_sb);

		err = fsnotify_add_mark(sbinfo->fsn_mark,
					&path.dentry->d_sb->s_fsnotify_marks,
					FSNOTIFY_OBJ_TYPE_SB, 0, NULL);
		if (err < 0) {
			fakeowner_err("Failed to add inotify mark");
			goto out_put_path;
		}
		fakeowner_debug("fsnotify mark added");
	} else {
		fakeowner_err("expected submount, but did not get one");
	}
#endif

	sb->s_root->d_fsdata = dentry;
	sbinfo->userns = get_user_ns(dentry->d_sb->s_user_ns);
	fakeowner_copyattr(dentry->d_inode, sb->s_root->d_inode);

	dentry = NULL;
	err = 0;

out_put_path:
	path_put(&path);

out_free_name:
	kfree(name);

	dput(dentry);

	return err;
}

static struct dentry *fakeowner_mount(struct file_system_type *fs_type,
				      int flags, const char *dev_name,
				      void *data)
{
	struct fakeowner_data d = { data, dev_name };

	return mount_nodev(fs_type, flags, &d, fakeowner_fill_super);
}

static struct file_system_type fakeowner_type = {
	.owner		= THIS_MODULE,
	.name		= "fakeowner",
	.mount		= fakeowner_mount,
	.kill_sb	= kill_anon_super,
	.fs_flags	= FS_USERNS_MOUNT,
};

static void fakeowner_inode_init_once(void *foo)
{
	struct inode *inode = foo;

	inode_init_once(inode);
}

static int __init fakeowner_init(void)
{
	fakeowner_kmemcache = KMEM_CACHE(fsnotify_mark,
					 SLAB_PANIC | SLAB_ACCOUNT);

	fakeowner_inode_cachep = kmem_cache_create("fakeowner_inode",
			sizeof(struct fakeowner_inode), 0,
			SLAB_HWCACHE_ALIGN|SLAB_ACCOUNT|SLAB_RECLAIM_ACCOUNT,
			fakeowner_inode_init_once);

	return register_filesystem(&fakeowner_type);
}

static void __exit fakeowner_exit(void)
{
	unregister_filesystem(&fakeowner_type);
}

MODULE_ALIAS_FS("fakeowner");
MODULE_AUTHOR("Frédéric Dalleau <frederic.dalleau@docker.com>");
MODULE_AUTHOR("Piotr Stankiewicz <piotr.stankiewicz@docker.com>");
MODULE_DESCRIPTION("Implement file ownership using extended attributes. Based on shiftfs.");
MODULE_LICENSE("GPL v2");
module_init(fakeowner_init)
module_exit(fakeowner_exit)
