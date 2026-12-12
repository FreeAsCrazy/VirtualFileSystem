/*
 * VirtualFileSystem：VirtualFileSystem 路径重定向 KPM。
 * 章节：常量 → 内核符号 → 数据结构 → 规则/state → d_op/钩子 → 命令 → 初始化。
 */
#include <compiler.h>
#include <kpmodule.h>
#include <ktypes.h>
#include <kputils.h>
#include <linux/printk.h>
#include <linux/kallsyms.h>
#include <asm/current.h>
#include <hook.h>

/* 常量 */
#define VFS_NAME "VirtualFileSystem"
#define VFS_VER "0.1"
#define VFS_PATH_MAX 1024
#define VFS_LINK_PATH_MAX 4096
#define VFS_LINK_BUF_MAX (2 * VFS_LINK_PATH_MAX + 2)
#define VFS_NAME_MAX 256
#define VFS_HASH 1024
#define VFS_O_RDONLY 0
#define VFS_O_CREAT 0100
#define VFS_O_EXCL 0200
#define VFS_O_NOCTTY 0400
#define VFS_O_DIRECTORY 040000
#define VFS_O_LARGEFILE 0100000
#define VFS_S_IFMT 0170000
#define VFS_S_IFDIR 0040000
#define VFS_S_IFREG 0100000
#define VFS_S_IFLNK 0120000
#define VFS_LOOKUP_FOLLOW 0x1
#define VFS_LOOKUP_DIRECTORY 0x4
#define VFS_DEFAULT_POLLMASK (0x1 | 0x4 | 0x40 | 0x100)
#define VFS_GFP_KERNEL 0xcc0
#define VFS_EPERM 1
#define VFS_ENOENT 2
#define VFS_EIO 5
#define VFS_ESPIPE 29
#define VFS_ECHILD 10
#define VFS_EAGAIN 11
#define VFS_ENOMEM 12
#define VFS_ENOSPC 28
#define VFS_ENODEV 19
#define VFS_ELOOP 40
#define VFS_EACCES 13
#define VFS_ENOTDIR 20
#define VFS_EINVAL 22
#define VFS_ENOSYS 38
#define VFS_EOPNOTSUPP 95
#define VFS_SEEK_SET 0
#define VFS_SEEK_CUR 1
#define VFS_SEEK_END 2
#define VFS_ENOTTY 25
#define VFS_STATE_MAGIC 0x4e4d5354U
#define VFS_MAX_RULES 8192
#define VFS_MAX_TOTAL 8192
#define VFS_RECURSE_MAX 8
#define VFS_ITER_MAX 1024
#define VFS_MAX_SYNTHETIC 8192
#define VFS_MAX_SOPS 16
#define VFS_MAX_STRING_BYTES (4UL * 1024 * 1024)
/* boot.img 实测：s_type=40, s_op=48, s_magic=96。 */
#define SB_SOP 48
#define SB_MAGIC 96
/* 本内核 sizeof(super_operations)=280（QUOTA 3 回调 + KABI 4 槽）。 */
#define SOP_COPY_BYTES 280
/* inode：i_op=32，i_sb=40，i_mapping=48；校验 i_sb 与 mapping->host。 */
#define INODE_SB 40
#define INODE_MAPPING 48
#define INODE_OPFLAGS 2
#define INODE_RWSEM 160
#define IOP_FASTPERM 0x0001U
#define VFS_MAX_STATES 8192
#define VFS_FLAG_HIDE 0x1
#define VFS_FLAG_REPLACE 0x2
/* 64 位虚拟位置标记 "nm" */
#define VFS_POS_MAGIC 0x6e6dULL
#define VFS_POS_DONE 0x80000000U
#define VFS_POS_IS_MAGIC(p) ((((u64)(p)) >> 48) == VFS_POS_MAGIC)
/* merge 目录阶段 2（原目录条目）位置标记 */
#define VFS_POS_MAGIC2 0x6e6eULL
#define VFS_POS_IS_MAGIC2(p) ((((u64)(p)) >> 48) == VFS_POS_MAGIC2)
/* 4.19 file_operations 槽位 */
#define FOP_LLSEEK 1
#define FOP_READ 2
#define FOP_WRITE 3
#define FOP_ITERATE 6
#define FOP_ITERATE_SHARED 7
#define FOP_READ_ITER 4
#define FOP_WRITE_ITER 5
#define FOP_POLL 8
#define FOP_IOCTL 9
#define FOP_COMPAT_IOCTL 10
#define FOP_MMAP 11
#define FOP_OPEN 13
#define FOP_FLUSH 14
#define FOP_RELEASE 15
#define FOP_FSYNC 16
#define FOP_SENDPAGE 19
#define FOP_SPLICE_WRITE 23
#define FOP_SPLICE_READ 24
#define FOP_FALLOCATE 26
#define FOP_COPY_FILE_RANGE 28
#define FOP_CLONE_FILE_RANGE 29
#define FOP_FADVISE 31
#define KIOCB_FILP 0
#define KIOCB_COMPLETE 16
#define FOP_SLOTS 32
#define FOP_ALLOC_SLOTS 40
/* 4.19.325 inode_operations 槽位 */
#define IOP_LOOKUP 0
#define IOP_GET_LINK 1
#define IOP_PERMISSION 2
#define IOP_PERMISSION2 3
#define IOP_SETATTR 14
#define IOP_SETATTR2 15
#define VFS_ATTR_MODE (1U << 0)
#define VFS_ATTR_UID (1U << 1)
#define VFS_ATTR_GID (1U << 2)
#define VFS_ATTR_SIZE (1U << 3)
#define VFS_ATTR_ATIME (1U << 4)
#define VFS_ATTR_MTIME (1U << 5)
#define VFS_ATTR_CTIME (1U << 6)
#define VFS_ATTR_ATIME_SET (1U << 7)
#define VFS_ATTR_MTIME_SET (1U << 8)
#define VFS_ATTR_FORCE (1U << 9)
#define VFS_ATTR_KILL_SUID (1U << 11)
#define VFS_ATTR_KILL_SGID (1U << 12)
#define VFS_ATTR_FILE (1U << 13)
#define VFS_ATTR_KILL_PRIV (1U << 14)
#define VFS_ATTR_OPEN (1U << 15)
#define VFS_ATTR_TIMES_SET (1U << 16)
#define VFS_ATTR_TOUCH (1U << 17)
#define VFS_ATTR_META_OK \
    (VFS_ATTR_MODE | VFS_ATTR_UID | VFS_ATTR_GID | VFS_ATTR_SIZE | \
     VFS_ATTR_ATIME | VFS_ATTR_MTIME | VFS_ATTR_CTIME | VFS_ATTR_ATIME_SET | \
     VFS_ATTR_MTIME_SET | VFS_ATTR_FORCE | VFS_ATTR_KILL_SUID | \
     VFS_ATTR_KILL_SGID | VFS_ATTR_FILE | VFS_ATTR_KILL_PRIV | VFS_ATTR_OPEN | \
     VFS_ATTR_TIMES_SET | VFS_ATTR_TOUCH)
#define IOP_SLOTS 24
#define IOP_ALLOC_SLOTS 32
/* 4.19 固定偏移 */
#define D_PARENT 24
#define D_NAME 32   /* qstr：len@36，name@40 */
#define D_INODE 48
#define D_FLAGS 0
#define D_LOCK 88   /* d_lockref.lock */
#define D_OP 96     /* d_op 紧邻 d_sb */
#define D_SB 104
#define DCACHE_OP_REVALIDATE 0x00000004U
#define DCACHE_OP_WEAK_REVALIDATE 0x00000800U
#define F_INODE 32
#define F_OP 40
#define F_FLAGS 64
#define PATH_MNT 0
#define PATH_DENTRY 8
struct dentry;
struct inode;
struct file;
struct super_block;
struct vfsmount;
/* path：{ mnt, dentry } */
struct vfs_path {
    void *mnt;
    void *dentry;
};
extern unsigned int kpver;
/* 初始化时探测 */
static unsigned int g_off_iop;
static unsigned int g_off_ifop;
static unsigned int g_iop_getattr = 16;
static unsigned int g_off_fpos;   /* file::f_pos，运行时探测 */
static int g_gat_fixed;
static const char *g_gat_src = "default";
static const char *g_iop_src;

/* 解析的内核符号 */
/* 内核函数指针类型 */
typedef int (*vfs_kern_path_fn)(const char *, unsigned int, void *);
typedef void (*vfs_path_put_fn)(const void *);
typedef struct file *(*vfs_filp_open_fn)(const char *, int, u16);
typedef void (*vfs_fput_fn)(struct file *);
typedef long (*vfs_vfs_read_fn)(struct file *, char __user *, size_t, long *);
typedef long (*vfs_vfs_write_fn)(struct file *, const char __user *, size_t, long *);
typedef long (*vfs_vfs_llseek_fn)(struct file *, long, int);
typedef int (*vfs_vfs_getattr_fn)(const void *, void *, u32, unsigned int);
typedef int (*vfs_vfs_truncate_fn)(const void *, long long);
typedef const char *(*vfs_vfs_get_link_fn)(void *, void *);
typedef int (*vfs_vfs_fadvise_fn)(struct file *, long long, long long, int);
typedef long (*vfs_vfs_copy_file_range_fn)(struct file *, long long, struct file *,
                                          long long, size_t, unsigned int);
typedef char *(*vfs_d_path_fn)(const void *, char *, int);
typedef int (*vfs_mnt_want_write_fn)(void *);
typedef void (*vfs_mnt_drop_write_fn)(void *);
typedef void *(*vfs_kthread_create_fn)(int (*)(void *), void *, int,
                                       const char *, ...);
typedef int (*vfs_kthread_stop_fn)(void *);
typedef int (*vfs_kthread_should_stop_fn)(void);
typedef int (*vfs_wake_up_process_fn)(void *);
typedef void (*vfs_rwsem_op_fn)(void *);
typedef int (*vfs_notify_change_fn)(void *, void *, void **);
typedef int (*vfs_notify_change2_fn)(void *, void *, void *, void **);
typedef struct inode *(*vfs_new_inode_fn)(void *);
typedef void (*vfs_d_add_fn)(struct dentry *, struct inode *);
typedef int (*vfs_d_invalidate_fn)(struct dentry *);
typedef void (*vfs_iput_fn)(struct inode *);
typedef struct inode *(*vfs_igrab_fn)(struct inode *);
typedef struct dentry *(*vfs_d_find_alias_fn)(struct inode *);
typedef void (*vfs_dput_fn)(struct dentry *);
struct lockref;
typedef void (*vfs_lockref_get_fn)(struct lockref *);
typedef void (*vfs_shrink_dcache_parent_fn)(struct dentry *);
typedef struct dentry *(*vfs_d_hash_lookup_fn)(void *, void *);
typedef int (*vfs_generic_permission_fn)(void *, int);
typedef int (*vfs_inode_getsec_fn)(void *, const char *, void **, int);
typedef int (*vfs_inode_setsec_fn)(void *, const char *, const void *, size_t, int);
typedef int (*vfs_getsecctx_fn)(void *, void **, u32 *);
typedef int (*vfs_notifysecctx_fn)(void *, void *, u32);
typedef void (*vfs_release_secctx_fn)(void *, u32);
typedef void (*vfs_getsecid_fn)(void *, u32 *);
typedef void *(*vfs_proc_create_fn)(const char *, u16, void *, const void *);
typedef void (*vfs_proc_remove_fn)(const char *, void *);
typedef void *(*vfs_kmalloc_fn)(size_t, u32);
typedef void (*vfs_kfree_fn)(const void *);
typedef unsigned long (*vfs_spin_lock_fn)(void *);
typedef void (*vfs_spin_unlock_fn)(void *, unsigned long);
typedef void (*vfs_generic_fillattr_fn)(void *, void *);
typedef void (*vfs_msleep_fn)(unsigned int);
typedef void (*vfs_make_bad_inode_fn)(struct inode *);
typedef void (*vfs_clear_inode_fn)(struct inode *);
typedef void (*vfs_truncate_pages_fn)(void *);
typedef void (*vfs_mutex_init_fn)(void *, const char *, void *);
typedef void (*vfs_mutex_op_fn)(void *);
typedef void (*vfs_sync_rcu_fn)(void);
typedef const void *(*vfs_prepare_cred_fn)(void *);
typedef const void *(*vfs_override_creds_fn)(const void *);
typedef void (*vfs_revert_creds_fn)(const void *);
typedef void (*vfs_abort_creds_fn)(const void *);
/* 符号：路径与文件 */
static vfs_kern_path_fn g_kern_path;
static vfs_path_put_fn g_path_put;
static vfs_filp_open_fn g_filp_open;
static vfs_fput_fn g_fput;
static vfs_vfs_read_fn g_vfs_read;
static vfs_vfs_write_fn g_vfs_write;
static vfs_vfs_llseek_fn g_vfs_llseek;
static vfs_vfs_getattr_fn g_vfs_getattr;
static vfs_vfs_truncate_fn g_vfs_truncate;
static vfs_vfs_get_link_fn g_vfs_get_link;
static vfs_vfs_fadvise_fn g_vfs_fadvise;
static vfs_vfs_copy_file_range_fn g_vfs_copy_file_range;
static vfs_d_path_fn g_d_path;
static vfs_mnt_want_write_fn g_mnt_want_write;
static vfs_mnt_drop_write_fn g_mnt_drop_write;
static vfs_kthread_create_fn g_kthread_create;
static vfs_kthread_stop_fn g_kthread_stop;
static vfs_kthread_should_stop_fn g_kthread_should_stop;
static vfs_wake_up_process_fn g_wake_up_process;
static void *g_sop_thread;
static vfs_rwsem_op_fn g_down_write;
static vfs_rwsem_op_fn g_up_write;
static vfs_notify_change_fn g_notify_change;
static vfs_notify_change2_fn g_notify_change2;
/* 符号：inode/dentry */
static vfs_new_inode_fn g_new_inode;
static vfs_d_add_fn g_d_add;
static vfs_d_invalidate_fn g_d_invalidate;
static vfs_iput_fn g_iput;
static vfs_igrab_fn g_igrab;
static vfs_d_find_alias_fn g_d_find_alias;
static vfs_dput_fn g_dput;
static vfs_lockref_get_fn g_lockref_get;
static vfs_shrink_dcache_parent_fn g_shrink_dcache_parent;
static vfs_d_hash_lookup_fn g_d_hash_lookup;
static vfs_generic_permission_fn g_generic_permission;
/* 符号：LSM/xattr */
static vfs_inode_getsec_fn g_inode_getsecurity;
static vfs_inode_setsec_fn g_inode_setsecurity;
static vfs_getsecctx_fn g_getsecctx;
static vfs_notifysecctx_fn g_notifysecctx;
static vfs_release_secctx_fn g_release_secctx;
static vfs_getsecid_fn g_getsecid;
/* 符号：proc/内存/锁 */
static vfs_proc_create_fn g_proc_create;
static vfs_proc_remove_fn g_proc_remove;
static vfs_kmalloc_fn g_kmalloc;
static vfs_kfree_fn g_kfree;
static vfs_spin_lock_fn g_spin_lock;
static vfs_spin_unlock_fn g_spin_unlock;
static vfs_sync_rcu_fn g_sync_rcu;
static vfs_prepare_cred_fn g_prepare_cred;
static vfs_override_creds_fn g_override_creds;
static vfs_revert_creds_fn g_revert_creds;
static vfs_abort_creds_fn g_abort_creds;
static const void *g_pending_cred;
static vfs_generic_fillattr_fn g_generic_fillattr;
static vfs_msleep_fn g_msleep;
static vfs_make_bad_inode_fn g_make_bad_inode;
static vfs_clear_inode_fn g_clear_inode;
/* 符号：s_op 相关 */
static void *g_evict_fns[4];
static void *g_drop_fns[4];
static void *g_kernfs_sops;
static vfs_truncate_pages_fn g_truncate_pages;
static vfs_mutex_init_fn g_mutex_init;
static vfs_mutex_op_fn g_mutex_lock;
static vfs_mutex_op_fn g_mutex_unlock;
/* 命令互斥 */
static char g_cmd_mutex[64] __attribute__((aligned(16)));
static int g_cmd_mutex_ok;
/* 字符串记账 */
static unsigned long g_str_bytes;   /* 已发布路径字符串字节数 */
static volatile u32 g_str_lock;

/* 最小 libc，不依赖内核函数 */
static void *vfs_memset(void *d, int c, size_t n)
{
    unsigned char *p = (unsigned char *)d;
    while (n--)
        *p++ = (unsigned char)c;
    return d;
}
static void *vfs_memcpy(void *d, const void *s, size_t n)
{
    unsigned char *a = (unsigned char *)d;
    const unsigned char *b = (const unsigned char *)s;
    while (n--)
        *a++ = *b++;
    return d;
}
static size_t vfs_strlen(const char *s)
{
    size_t n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}
static int vfs_strcmp(const char *a, const char *b)
{
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return (unsigned char)*a - (unsigned char)*b;
}
static int vfs_strncmp(const char *a, const char *b, size_t n)
{
    while (n && *a && *a == *b) {
        a++;
        b++;
        n--;
    }
    if (!n)
        return 0;
    return (unsigned char)*a - (unsigned char)*b;
}
static char *vfs_strdup(const char *s)
{
    size_t n;
    char *p;
    unsigned long fl = 0;
    int over;
    if (!s)
        return 0;
    n = vfs_strlen(s) + 1;
    p = (char *)g_kmalloc(n, VFS_GFP_KERNEL);
    if (!p)
        return 0;
    vfs_memcpy(p, s, n);
    /* 字符串预算硬上限，不越界。 */
    if (g_spin_lock)
        fl = g_spin_lock((void *)&g_str_lock);
    over = n > VFS_MAX_STRING_BYTES ||
           g_str_bytes > VFS_MAX_STRING_BYTES - (unsigned long)n;
    if (!over)
        g_str_bytes += (unsigned long)n;
    if (g_spin_unlock)
        g_spin_unlock((void *)&g_str_lock, fl);
    if (over) {
        g_kfree(p);
        return 0;
    }
    return p;
}
static void vfs_str_free(char **pp)
{
    char *p;
    unsigned long n, fl = 0;
    if (!pp || !(p = *pp))
        return;
    *pp = 0;
    n = (unsigned long)vfs_strlen(p) + 1;
    if (g_spin_lock)
        fl = g_spin_lock((void *)&g_str_lock);
    if (g_str_bytes >= n)
        g_str_bytes -= n;
    if (g_spin_unlock)
        g_spin_unlock((void *)&g_str_lock, fl);
    g_kfree(p);
}

/* 锁：优先使用内核 raw spinlock */
struct vfs_lock {
    volatile u32 v;
};
static struct vfs_lock g_rule_lock;
static struct vfs_lock g_state_lock;
static struct vfs_lock g_out_lock;
static struct vfs_lock g_open_lock;
static unsigned long vfs_lock_irqsave(struct vfs_lock *l)
{
    if (g_spin_lock)
        return g_spin_lock((void *)&l->v);
    return 0;
}
static void vfs_unlock_irqrestore(struct vfs_lock *l, unsigned long fl)
{
    if (g_spin_unlock)
        g_spin_unlock((void *)&l->v, fl);
}

/* 数据结构 */
struct vfs_rule {
    struct vfs_rule *next;
    char *original_path;
    char *new_path;
    u32 flags;
    u32 uid_start, uid_end;
    u32 deny_start, deny_end;
    int active;
    int pending;
    void *inode;
    void *pinode;
};
struct vfs_child {
    struct vfs_child *next;
    char *name;
    char *new_path;
    void *target_inode;   /* 真实 target（存在时直接走真实 lookup） */
    u32 backing_type;
    u32 flags;
    u32 uid_start, uid_end;
    u32 deny_start, deny_end;
    int active;
    int pending;
};
struct vfs_entry {
    struct vfs_entry *next;
    char *new_path;
    void *backing;        /* 当前 UID 条目的 backing inode */
    void *bmnt;           /* xattr/修改使用的 backing 路径 */
    void *bdentry;
    void *bfile;          /* 当前 UID 条目的 backing 目录 file（readdir 用） */
    u32 uid_start, uid_end;
    u32 deny_start, deny_end;
    int active;
};
struct vfs_child_snap {
    int found;
    u32 flags;
    u32 uid_start, uid_end;
    u32 deny_start, deny_end;
    void *target_inode;
    u32 backing_type;
    int pending;
    char new_path[VFS_PATH_MAX];
};
struct vfs_extra_name {
    struct vfs_extra_name *next;
    char *name;
};
struct vfs_state {
    u32 magic;
    struct vfs_state *next;
    void *inode;
    void *orig_iop;
    void *fake_iop;
    void *orig_fop;
    void *fake_fop;
    char *new_path;             /* backing 路径 */
    void *sb;             /* synthetic 父 sb */
    char *dir_path;              /* state 所属目录路径 */
    void *backing;        /* synthetic 的权限 backing */
    void *parent_inode;   /* 删除规则用的父 inode */
    char name[VFS_NAME_MAX]; /* synthetic 子项名 */
    u32 uid_start, uid_end, deny_start, deny_end;
    void *new_dir_file;          /* replace 目录 backing fd */
    int synthetic;
    int active;
    int passthru;
    int is_dir;
    int replace_dir;
    int evicted;
    void *inode_ref;
    struct vfs_entry *entries;
    struct vfs_child *children;
    struct vfs_extra_name *extra_names;    /* 非显式子项名，卸载时恢复 d_op */
};
struct vfs_open {
    struct vfs_open *next;
    void *file;
    void *rfile;
    void *inode;
    void *orig_fop;
    int refs;
    int dead;
    int synthetic;
};

/* fake d_op 按 0x140 整表复制：本内核含 Android KABI 扩展槽
 * （d_canonical_path 等），只复制标准槽会写坏。 */
#define VFS_DOP_BYTES 0x140
#define VFS_DOP_MAX 8
struct vfs_dops_fake {
    u8 ops[VFS_DOP_BYTES] __attribute__((aligned(64)));
    void *orig;
};
/* d_op 表 */
static struct vfs_dops_fake g_dops_table[VFS_DOP_MAX];
/* 跟踪已挂 fake d_op 的 dentry，clear/卸载时逐个恢复，避免依赖名字查找。 */
struct vfs_dops_ref {
    struct vfs_dops_ref *next;
    void *dentry;
};
static struct vfs_dops_ref *g_dops_refs;
static int g_dops_closed;
static u8 g_dops_null[VFS_DOP_BYTES] __attribute__((aligned(64)));
static struct vfs_lock g_dops_lock;
static int g_dops_logged;
static int g_dops_ok;
static int vfs_d_revalidate(void *dentry, unsigned int flags);
static int vfs_d_weak_revalidate(void *dentry, unsigned int flags);
/* 全局表 */
static struct vfs_state *g_states[VFS_HASH];
static struct vfs_open *g_opens[VFS_HASH];
static struct vfs_rule *g_rules;
/* 运行计数 */
static int g_rule_count;
static int g_internal;
static int g_rule_total;
static int g_child_total;
static int g_extra_total;
static int g_state_count;
static int g_open_count;
static int g_proc_open_count;
/* 卸载闸状态 */
static struct vfs_lock g_gate_lock;
static int g_inflight;
static int g_paused;
/* security_inode_* mutation hook + xattr 读写替换 */
#define VFS_MUT_HOOKS 12
static void *g_mut_targets[VFS_MUT_HOOKS];
static void *g_mut_befores[VFS_MUT_HOOKS];
static void *g_mut_afters[VFS_MUT_HOOKS];
static int g_mut_count;
static int g_mut_ready;
static int g_unloading;
static int g_finalizing;
static int g_update_total;
static int g_synth_total;
#define VFS_MAX_UPDATES 16384
static void vfs_cmd_lock(void)
{
    if (g_cmd_mutex_ok)
        g_mutex_lock(g_cmd_mutex);
}
static void vfs_cmd_unlock(void)
{
    if (g_cmd_mutex_ok)
        g_mutex_unlock(g_cmd_mutex);
}
static int g_active;
static int g_deferred_start;
static int g_gat_depth;
static int g_open_depth;
static int g_iter_depth;
static int g_core_ready;
static unsigned int g_getattr_calls;

/* proc 输出 */
static char *g_out;
static unsigned int g_out_len;
static unsigned int g_out_cap;
static unsigned int g_out_pos;

/* 前置声明 */
static struct dentry *vfs_lookup(struct inode *dir, struct dentry *dentry, unsigned int flags);
static int vfs_getattr(const void *path, void *stat, u32 mask, unsigned int qflags);
static int vfs_open(struct inode *inode, struct file *file);
static int vfs_release(struct inode *inode, struct file *file);
static long vfs_read(struct file *file, char __user *buf, size_t count, long *ppos);
static long vfs_write(struct file *file, const char __user *buf, size_t count, long *ppos);
static long vfs_llseek(struct file *file, long off, int whence);
static int vfs_iterate(struct file *file, void *ctx);
static int vfs_mmap(struct file *file, void *vma);
static long vfs_read_iter(void *iocb, void *iter);
static long vfs_write_iter(void *iocb, void *iter);
static int vfs_fsync(struct file *file, long start, long end, int datasync);
static long vfs_ioctl(struct file *file, unsigned int cmd, unsigned long arg);
static long vfs_compat_ioctl(struct file *file, unsigned int cmd, unsigned long arg);
static long vfs_splice_read(struct file *file, long *ppos, void *pipe, size_t len, unsigned int flags);
static long vfs_splice_write(void *pipe, struct file *file, long *ppos, size_t len, unsigned int flags);
static long vfs_fallocate(struct file *file, int mode, long off, long len);
static long vfs_copy_file_range(struct file *in, long in_off, struct file *out,
                               long out_off, size_t len, unsigned int flags);
static unsigned int vfs_poll(struct file *file, void *wait);
static int vfs_flush(struct file *file, void *id);
static long vfs_fadvise(struct file *file, long start, long len, int advice);
static long vfs_sendpage(struct file *file, void *page, int offset, size_t size,
                        long *ppos, int more);

/* 辅助函数 */
static u32 vfs_hash_ptr(const void *p)
{
    unsigned long v = (unsigned long)p;
    v ^= v >> 33;
    v *= 0xff51afd7ed558ccdUL;
    v ^= v >> 33;
    return (u32)(v & (VFS_HASH - 1));
}
static struct vfs_state *vfs_state_get(void *inode)
{
    struct vfs_state *s;
    u32 b = vfs_hash_ptr(inode);
    __sync_synchronize();
    for (s = g_states[b]; s; s = s->next)
        if (s->inode == inode)
            return s;
    return 0;
}
static struct vfs_state *vfs_state_create(void *inode, int pin)
{
    struct vfs_state *s;
    unsigned long fl;
    if (g_state_count >= VFS_MAX_STATES)
        return 0;
    s = (struct vfs_state *)g_kmalloc(sizeof(*s), VFS_GFP_KERNEL);
    if (!s)
        return 0;
    vfs_memset(s, 0, sizeof(*s));
    s->magic = VFS_STATE_MAGIC;
    s->inode = inode;
    if (pin && g_igrab)
        s->inode_ref = g_igrab((struct inode *)inode);
    fl = vfs_lock_irqsave(&g_state_lock);
    {
        u32 b = vfs_hash_ptr(inode);
        s->next = g_states[b];
        __sync_synchronize();
        g_states[b] = s;
        g_state_count++;
    }
    vfs_unlock_irqrestore(&g_state_lock, fl);
    return s;
}
static struct vfs_open *vfs_open_get(void *file)
{
    struct vfs_open *o;
    u32 b = vfs_hash_ptr(file);
    unsigned long fl = vfs_lock_irqsave(&g_open_lock);
    for (o = g_opens[b]; o; o = o->next) {
        if (o->file == file && !o->dead) {
            o->refs++;
            vfs_unlock_irqrestore(&g_open_lock, fl);
            return o;
        }
    }
    vfs_unlock_irqrestore(&g_open_lock, fl);
    return 0;
}
static void vfs_open_put(struct vfs_open *o)
{
    unsigned long fl;
    void *rf = 0;
    int free_it = 0;
    if (!o)
        return;
    fl = vfs_lock_irqsave(&g_open_lock);
    if (--o->refs == 0 && o->dead) {
        u32 b = vfs_hash_ptr(o->file);
        struct vfs_open **pp = &g_opens[b];
        while (*pp) {
            if (*pp == o) {
                *pp = o->next;
                g_open_count--;
                break;
            }
            pp = &(*pp)->next;
        }
        rf = o->rfile;
        free_it = 1;
    }
    vfs_unlock_irqrestore(&g_open_lock, fl);
    if (free_it) {
        if (rf)
            g_fput((struct file *)rf);
        g_kfree(o);
    }
}
static int vfs_open_set(void *file, void *rfile, void *orig_fop, int synthetic, void *inode)
{
    struct vfs_open *o;
    u32 b;
    unsigned long fl;
    if (!file)
        return -VFS_EINVAL;
    o = (struct vfs_open *)g_kmalloc(sizeof(*o), VFS_GFP_KERNEL);
    if (!o)
        return -VFS_ENOMEM;
    o->file = file;
    o->rfile = rfile;
    o->inode = inode;
    o->orig_fop = orig_fop;
    o->synthetic = synthetic;
    o->refs = 1;      /* release() 持有的引用 */
    o->dead = 0;
    b = vfs_hash_ptr(file);
    fl = vfs_lock_irqsave(&g_open_lock);
    o->next = g_opens[b];
    g_opens[b] = o;
    g_open_count++;
    vfs_unlock_irqrestore(&g_open_lock, fl);
    return 0;
}
static void vfs_open_del(void *file)
{
    u32 b = vfs_hash_ptr(file);
    struct vfs_open *o, *found = 0;
    unsigned long fl = vfs_lock_irqsave(&g_open_lock);
    for (o = g_opens[b]; o; o = o->next) {
        if (o->file == file && !o->dead) {
            found = o;
            o->dead = 1;
            break;
        }
    }
    vfs_unlock_irqrestore(&g_open_lock, fl);
    if (found)
        vfs_open_put(found);   /* 释放 release() 引用 */
}

/* f_op / i_op 访问 */
static void *vfs_path_sb(struct vfs_path *p)
{
    void *mnt = p ? p->mnt : 0;
    return mnt ? *(void **)((char *)mnt + 8) : 0;   /* mnt_sb */
}
static inline void *vfs_inode_sb(void *inode) { return *(void **)((char *)inode + INODE_SB); }
static inline void *vfs_inode_mapping(void *inode) { return *(void **)((char *)inode + INODE_MAPPING); }
static void *vfs_inode_mapping_checked(void *inode)
{
    void *m = vfs_inode_mapping(inode);
    if (!m || (unsigned long)m < 0xffff000000000000UL)
        return 0;
    if (*(void **)m != inode)
        return 0;
    return m;
}
static inline void *vfs_inode_iop(void *inode) { return *(void **)((char *)inode + g_off_iop); }
static inline void *vfs_inode_fop(void *inode) { return *(void **)((char *)inode + g_off_ifop); }
static inline void vfs_inode_set_iop(void *inode, void *p) { *(void **)((char *)inode + g_off_iop) = p; }
static inline void vfs_inode_set_fop(void *inode, void *p) { *(void **)((char *)inode + g_off_ifop) = p; }
static inline void *vfs_slot(void *ops, int slot)
{
    return ops ? ((void **)ops)[slot] : 0;
}
static inline void vfs_setslot(void *ops, int slot, void *fn)
{
    if (ops)
        ((void **)ops)[slot] = fn;
}
static void *vfs_dup_ops(void *orig, int copy_slots, int alloc_slots)
{
    void *p = g_kmalloc((size_t)alloc_slots * sizeof(void *), VFS_GFP_KERNEL);
    if (!p)
        return 0;
    vfs_memset(p, 0, (size_t)alloc_slots * sizeof(void *));
    if (orig)
        vfs_memcpy(p, orig, (size_t)copy_slots * sizeof(void *));
    return p;
}
static void vfs_sync_backing_pos(struct file *file, struct file *rf)
{
    struct vfs_state *st = vfs_state_get(*(void **)((char *)file + F_INODE));
    void *orig_llseek = st ? vfs_slot(st->orig_fop, FOP_LLSEEK) : 0;
    long cur;
    if (!rf || !orig_llseek)
        return;
    cur = ((long (*)(struct file *, long, int))(void *)orig_llseek)
        (file, 0, VFS_SEEK_CUR);
    if (cur >= 0)
        g_vfs_llseek(rf, cur, VFS_SEEK_SET);
}
static int vfs_orig_iterate(struct file *file, void *ctx, struct vfs_state *st);
static inline u32 vfs_inode_mode(void *inode) { return *(u16 *)inode; }
static inline u32 vfs_inode_uid(void *inode) { return *(u32 *)((char *)inode + 4); }
static inline u32 vfs_inode_gid(void *inode) { return *(u32 *)((char *)inode + 8); }
static inline void vfs_inode_set_mode(void *inode, u32 mode) { *(u16 *)inode = (u16)mode; }
static inline void vfs_inode_set_uid(void *inode, u32 uid) { *(u32 *)((char *)inode + 4) = uid; }
static inline void vfs_inode_set_gid(void *inode, u32 gid) { *(u32 *)((char *)inode + 8) = gid; }
static inline void *vfs_dentry_inode(void *dentry) { return *(void **)((char *)dentry + D_INODE); }
static inline void *vfs_dentry_sb(void *dentry) { return *(void **)((char *)dentry + D_SB); }
static void *vfs_lookup_sb(struct vfs_state *st, void *dir, void *dentry)
{
    void *isb, *dsb;
    if (!dir || !dentry)
        return 0;
    isb = vfs_inode_sb(dir);
    dsb = vfs_dentry_sb(dentry);
    if (!isb || !dsb || isb != dsb) {
        printk("VirtualFileSystem: sb 不一致 inode=%px dentry=%px st=%px\n",
               isb, dsb, st ? st->sb : 0);
        return 0;
    }
    if (st && st->sb && st->sb != isb) {
        printk("VirtualFileSystem: state sb 失效 %px inode_sb=%px\n", st->sb, isb);
        return 0;
    }
    return isb;
}
static const char *vfs_dentry_name(void *dentry)
{
    return *(const char **)((char *)dentry + D_NAME + 8);
}
static unsigned int vfs_dentry_namelen(void *dentry)
{
    return *(u32 *)((char *)dentry + D_NAME + 4);
}
static int vfs_name_eq(const char *a, unsigned int alen, const char *b)
{
    unsigned int i;
    if (!a || !b)
        return 0;
    for (i = 0; i < alen; i++)
        if (a[i] != b[i] || !b[i])
            return 0;
    return b[alen] == 0;
}
static int vfs_uid_match(u32 start, u32 end, u32 deny_start, u32 deny_end, u32 uid)
{
    if (deny_start && uid >= deny_start && uid <= deny_end)
        return 0;
    if (start == 0 && end == 0)
        return 1;   /* 默认作用域：所有 UID */
    return uid >= start && uid <= end;
}
/* 规则作用域优先级：精确 UID > 范围 > all > default。 */
static int vfs_uid_score(u32 start, u32 end)
{
    if (start == 0 && end == 0)
        return 0;
    if (start == 0 && end == 0xffffffffU)
        return 1;
    if (start == end)
        return 3;
    return 2;
}
/* 保护名单：root 对这些路径永远看到真实视图（规则对非 root 照常生效）。
 * 前缀：/proc/self、/data/adb；精确：/proc/VirtualFileSystem、/dev/kmsg、/proc/kmsg。 */
static int vfs_path_protected(const char *p)
{
    if (!p)
        return 0;
    if (!vfs_strncmp(p, "/proc/self", 10) && (p[10] == 0 || p[10] == '/'))
        return 1;
    if (!vfs_strncmp(p, "/data/adb", 9) && (p[9] == 0 || p[9] == '/'))
        return 1;
    if (!vfs_strcmp(p, "/proc/VirtualFileSystem") ||
        !vfs_strcmp(p, "/dev/kmsg") ||
        !vfs_strcmp(p, "/proc/kmsg"))
        return 1;
    return 0;
}
/* 按 UID 选 entry；调用方持 g_rule_lock。 */
static struct vfs_entry *vfs_entry_select_locked(struct vfs_state *st, u32 uid)
{
    struct vfs_entry *e, *best = 0;
    int best_score = -1;
    for (e = st->entries; e; e = e->next) {
        int score;
        if (!e->active ||
            !vfs_uid_match(e->uid_start, e->uid_end, e->deny_start, e->deny_end, uid))
            continue;
        score = vfs_uid_score(e->uid_start, e->uid_end);
        if (score >= best_score) {
            best_score = score;
            best = e;
        }
    }
    return best;
}
static struct vfs_entry *vfs_entry_select(struct vfs_state *st, u32 uid)
{
    struct vfs_entry *e;
    unsigned long fl;
    if (!st || st->magic != VFS_STATE_MAGIC || !st->active)
        return 0;
    if (uid == 0 && vfs_path_protected(st->dir_path))
        return 0;
    fl = vfs_lock_irqsave(&g_rule_lock);
    e = vfs_entry_select_locked(st, uid);
    vfs_unlock_irqrestore(&g_rule_lock, fl);
    return e;
}
static int vfs_state_has_entry_backing(struct vfs_state *st)
{
    struct vfs_entry *e;
    unsigned long fl;
    int found = 0;
    if (!st)
        return 0;
    fl = vfs_lock_irqsave(&g_rule_lock);
    for (e = st->entries; e; e = e->next)
        if (e->active && e->backing) {
            found = 1;
            break;
        }
    vfs_unlock_irqrestore(&g_rule_lock, fl);
    return found;
}
static int vfs_state_has_entry(struct vfs_state *st)
{
    struct vfs_entry *e;
    unsigned long fl;
    int found = 0;
    if (!st)
        return 0;
    fl = vfs_lock_irqsave(&g_rule_lock);
    for (e = st->entries; e; e = e->next)
        if (e->active) {
            found = 1;
            break;
        }
    vfs_unlock_irqrestore(&g_rule_lock, fl);
    return found;
}
/* 记录目标目录下已挂 d_op 的非显式子项名，卸载/删除时恢复。 */
static int vfs_extra_name_track(struct vfs_state *st, const char *name)
{
    struct vfs_extra_name *na, *p;
    unsigned long fl;
    int found = 0;
    if (!st || !name || !name[0])
        return 0;
    fl = vfs_lock_irqsave(&g_rule_lock);
    for (p = st->extra_names; p; p = p->next)
        if (!vfs_strcmp(p->name, name)) {
            found = 1;
            break;
        }
    if (found || g_extra_total >= VFS_MAX_TOTAL) {
        vfs_unlock_irqrestore(&g_rule_lock, fl);
        return found;
    }
    vfs_unlock_irqrestore(&g_rule_lock, fl);
    na = (struct vfs_extra_name *)g_kmalloc(sizeof(*na), VFS_GFP_KERNEL);
    if (!na)
        return 0;
    vfs_memset(na, 0, sizeof(*na));
    na->name = vfs_strdup(name);
    if (!na->name) {
        g_kfree(na);
        return 0;
    }
    fl = vfs_lock_irqsave(&g_rule_lock);
    for (p = st->extra_names; p; p = p->next)
        if (!vfs_strcmp(p->name, name)) {
            found = 1;
            break;
        }
    if (!found && g_extra_total < VFS_MAX_TOTAL) {
        na->next = st->extra_names;
        st->extra_names = na;
        na = 0;
        g_extra_total++;
        found = 1;
    }
    vfs_unlock_irqrestore(&g_rule_lock, fl);
    if (na) {
        vfs_str_free(&na->name);
        g_kfree(na);
    }
    return found;
}
static void vfs_extra_name_free(struct vfs_state *st)
{
    struct vfs_extra_name *a;
    unsigned long fl;
    if (!st)
        return;
    fl = vfs_lock_irqsave(&g_rule_lock);
    while (st->extra_names) {
        a = st->extra_names;
        st->extra_names = a->next;
        if (g_extra_total > 0)
            g_extra_total--;
        vfs_str_free(&a->name);
        g_kfree(a);
    }
    vfs_unlock_irqrestore(&g_rule_lock, fl);
}
static int vfs_entry_copy(struct vfs_state *st, u32 uid, char *out, int outlen)
{
    struct vfs_entry *e;
    unsigned long fl;
    int ret = -VFS_ENOENT;
    if (!st || st->magic != VFS_STATE_MAGIC || !st->active)
        return -VFS_ENOENT;
    if (uid == 0 && vfs_path_protected(st->dir_path))
        return -VFS_ENOENT;
    fl = vfs_lock_irqsave(&g_rule_lock);
    e = vfs_entry_select_locked(st, uid);
    if (!e)
        goto out;
    if (!e->new_path) {
        ret = -VFS_ENOENT;
        goto out;
    }
    {
        int n = (int)vfs_strlen(e->new_path);
        if (n >= outlen) {
            ret = -VFS_ENOSPC;
            goto out;
        }
        vfs_memcpy(out, e->new_path, (size_t)n + 1);
        ret = 0;
    }
out:
    vfs_unlock_irqrestore(&g_rule_lock, fl);
    return ret;
}
static struct vfs_entry *vfs_entry_add(struct vfs_state *st, const char *new_path,
                                     u32 uid_start, u32 uid_end,
                                     u32 deny_start, u32 deny_end)
{
    struct vfs_entry *e, *ne;
    char *rp;
    void *backing = 0, *bmnt = 0, *bdentry = 0;
    unsigned long fl;
    ne = (struct vfs_entry *)g_kmalloc(sizeof(*ne), VFS_GFP_KERNEL);
    if (ne)
        vfs_memset(ne, 0, sizeof(*ne));
    rp = new_path ? vfs_strdup(new_path) : 0;
    if (new_path && g_igrab) {
        int need = 1;
        struct vfs_path bp;
        fl = vfs_lock_irqsave(&g_rule_lock);
        for (e = st->entries; e; e = e->next)
            if (e->active && e->backing && e->bdentry && e->new_path &&
                !vfs_strcmp(e->new_path, new_path)) {
                need = 0;
                break;
            }
        vfs_unlock_irqrestore(&g_rule_lock, fl);
        if (need) {
            vfs_memset(&bp, 0, sizeof(bp));
            if (!g_kern_path(new_path, 0, &bp)) {
                void *bi = bp.dentry ? vfs_dentry_inode(bp.dentry) : 0;
                if (bi)
                    backing = g_igrab((struct inode *)bi);
                if (bi && backing) {
                    bmnt = bp.mnt;
                    bdentry = bp.dentry;
                } else {
                    g_path_put(&bp);
                }
            }
        }
    }
    fl = vfs_lock_irqsave(&g_rule_lock);
    for (e = st->entries; e; e = e->next)
        if (e->uid_start == uid_start && e->uid_end == uid_end)
            break;
    if (!e && ne) {
        e = ne;
        ne = 0;
        e->next = st->entries;
        st->entries = e;
    }
    if (e) {
        if (!(e->new_path && new_path && !vfs_strcmp(e->new_path, new_path))) {
            e->new_path = rp;   /* 旧字符串保留，避免读者 UAF */
            rp = 0;
        }
        e->uid_start = uid_start;
        e->uid_end = uid_end;
        e->deny_start = deny_start;
        e->deny_end = deny_end;
        e->active = 1;
        if (backing) {
            e->backing = backing;
            backing = 0;
        }
        if (bdentry) {
            e->bmnt = bmnt;
            e->bdentry = bdentry;
            bmnt = bdentry = 0;
        }
    }
    vfs_unlock_irqrestore(&g_rule_lock, fl);
    if (ne)
        g_kfree(ne);
    if (rp)
        g_kfree(rp);
    if (backing)
        g_iput((struct inode *)backing);
    if (bdentry) {
        struct vfs_path p = { bmnt, bdentry };
        g_path_put(&p);
    }
    return e;
}
static int vfs_entry_del(struct vfs_state *st, u32 uid_start, u32 uid_end,
                        u32 deny_start, u32 deny_end, int uid_filter)
{
    struct vfs_entry *e;
    unsigned long fl;
    int left = 0;
    fl = vfs_lock_irqsave(&g_rule_lock);
    for (e = st->entries; e; e = e->next) {
        if (!e->active)
            continue;
        if (!uid_filter ||
            (e->uid_start == uid_start && e->uid_end == uid_end &&
             e->deny_start == deny_start && e->deny_end == deny_end))
            e->active = 0;
        if (e->active)
            left++;
    }
    vfs_unlock_irqrestore(&g_rule_lock, fl);
    return left;
}
static int vfs_state_ok(const struct vfs_state *st, const void *inode)
{
    return st && st->magic == VFS_STATE_MAGIC && st->inode == inode;
}
/* 按 UID 选子项；调用方持 g_rule_lock。 */
static struct vfs_child *vfs_child_select_locked(struct vfs_state *st, const char *name,
                                               unsigned int len, u32 uid)
{
    struct vfs_child *c, *best = 0;
    int best_score = -1;
    for (c = st->children; c; c = c->next) {
        int score;
        if (!c->active || !vfs_name_eq(name, len, c->name))
            continue;
        if (!vfs_uid_match(c->uid_start, c->uid_end, c->deny_start, c->deny_end, uid))
            continue;
        score = vfs_uid_score(c->uid_start, c->uid_end);
        if (score >= best_score) {
            best_score = score;
            best = c;
        }
    }
    return best;
}
static int vfs_child_path_protected(struct vfs_state *st, const char *name,
                                   unsigned int len)
{
    char buf[VFS_PATH_MAX];
    int n;
    if (!st || !st->dir_path || len >= VFS_PATH_MAX)
        return 0;
    n = (int)vfs_strlen(st->dir_path);
    if (n <= 0 || n + 1 + (int)len >= VFS_PATH_MAX)
        return 0;
    vfs_memcpy(buf, st->dir_path, (size_t)n);
    buf[n] = '/';
    vfs_memcpy(buf + n + 1, name, len);
    buf[n + 1 + (int)len] = 0;
    return vfs_path_protected(buf);
}
/* 该名字在本目录下是否有规则。不区分 UID：root 建出的正 dentry 也要带
 * d_revalidate，否则隐藏 UID 会直接复用 root 的缓存绕过规则。 */
static int vfs_child_any(struct vfs_state *st, const char *name,
                        unsigned int len)
{
    struct vfs_child *c;
    unsigned long fl;
    if (!st || st->magic != VFS_STATE_MAGIC || !st->active)
        return 0;
    fl = vfs_lock_irqsave(&g_rule_lock);
    for (c = st->children; c; c = c->next) {
        if (c->active && vfs_name_eq(name, len, c->name)) {
            vfs_unlock_irqrestore(&g_rule_lock, fl);
            return 1;
        }
    }
    vfs_unlock_irqrestore(&g_rule_lock, fl);
    return 0;
}
static int vfs_child_pending(struct vfs_state *st, const char *name, unsigned int len)
{
    struct vfs_child *c;
    unsigned long fl;
    int hit = 0;
    if (!st || !name || !len)
        return 0;
    fl = vfs_lock_irqsave(&g_rule_lock);
    for (c = st->children; c; c = c->next) {
        if (c->active && c->pending && vfs_name_eq(name, len, c->name)) {
            hit = 1;
            break;
        }
    }
    vfs_unlock_irqrestore(&g_rule_lock, fl);
    return hit;
}
static void vfs_child_set_target(struct vfs_state *st, const char *name, unsigned int len,
                                u32 uid_start, u32 uid_end, void *inode)
{
    struct vfs_child *c;
    unsigned long fl;
    if (!st || !name)
        return;
    fl = vfs_lock_irqsave(&g_rule_lock);
    for (c = st->children; c; c = c->next) {
        if (c->active && vfs_name_eq(name, len, c->name) &&
            c->uid_start == uid_start && c->uid_end == uid_end) {
            c->target_inode = inode;
            c->pending = 0;
            break;
        }
    }
    vfs_unlock_irqrestore(&g_rule_lock, fl);
}
static int vfs_child_copy(struct vfs_state *st, const char *name, unsigned int len,
                         u32 uid, struct vfs_child_snap *out)
{
    struct vfs_child *c;
    unsigned long fl;
    vfs_memset(out, 0, sizeof(*out));
    if (!st || st->magic != VFS_STATE_MAGIC || !st->active)
        return -VFS_ENOENT;
    if (uid == 0 && vfs_child_path_protected(st, name, len))
        return -VFS_ENOENT;
    fl = vfs_lock_irqsave(&g_rule_lock);
    c = vfs_child_select_locked(st, name, len, uid);
    if (!c) {
        vfs_unlock_irqrestore(&g_rule_lock, fl);
        return -VFS_ENOENT;
    }
    out->found = 1;
    out->flags = c->flags;
    out->uid_start = c->uid_start;
    out->uid_end = c->uid_end;
    out->deny_start = c->deny_start;
    out->deny_end = c->deny_end;
    out->target_inode = c->target_inode;
    out->backing_type = c->backing_type;
    out->pending = c->pending;
    if (c->new_path) {
        int n = (int)vfs_strlen(c->new_path);
        if (n >= (int)sizeof(out->new_path)) n = (int)sizeof(out->new_path) - 1;
        vfs_memcpy(out->new_path, c->new_path, (size_t)n);
        out->new_path[n] = 0;
    }
    vfs_unlock_irqrestore(&g_rule_lock, fl);
    return 0;
}
static int vfs_child_flags(struct vfs_state *st, const char *name,
                          unsigned int len, u32 uid, u32 *flags)
{
    struct vfs_child *c;
    unsigned long fl;
    if (!st || st->magic != VFS_STATE_MAGIC || !st->active)
        return -VFS_ENOENT;
    if (uid == 0 && vfs_child_path_protected(st, name, len))
        return -VFS_ENOENT;
    fl = vfs_lock_irqsave(&g_rule_lock);
    c = vfs_child_select_locked(st, name, len, uid);
    if (!c) {
        vfs_unlock_irqrestore(&g_rule_lock, fl);
        return -VFS_ENOENT;
    }
    *flags = c->flags;
    vfs_unlock_irqrestore(&g_rule_lock, fl);
    return 0;
}
static int vfs_child_any_nonhide(struct vfs_state *st, const char *name,
                                unsigned int len)
{
    struct vfs_child *c;
    unsigned long fl;
    if (!st || st->magic != VFS_STATE_MAGIC || !st->active)
        return 0;
    fl = vfs_lock_irqsave(&g_rule_lock);
    for (c = st->children; c; c = c->next) {
        if (c->active && vfs_name_eq(name, len, c->name) &&
            !(c->flags & VFS_FLAG_HIDE)) {
            vfs_unlock_irqrestore(&g_rule_lock, fl);
            return 1;
        }
    }
    vfs_unlock_irqrestore(&g_rule_lock, fl);
    return 0;
}
static int vfs_path_valid(const char *p)
{
    size_t n, i;
    if (!p || p[0] != '/')
        return 0;
    n = vfs_strlen(p);
    if (n < 2 || n >= VFS_PATH_MAX)
        return 0;
    if (p[n - 1] == '/')
        return 0;
    for (i = 1; i < n; i++) {
        if (p[i] == '/' && p[i - 1] == '/')
            return 0;
    }
    for (i = 0; i < n; ) {
        size_t j = i + 1;
        size_t len;
        while (j < n && p[j] != '/')
            j++;
        len = j - i - 1;
        if (len == 1 && p[i + 1] == '.')
            return 0;
        if (len == 2 && p[i + 1] == '.' && p[i + 2] == '.')
            return 0;
        i = j;
    }
    return 1;
}
static void vfs_split_path(const char *path, char *dir, char *base)
{
    int n = (int)vfs_strlen(path);
    int i;
    if (n <= 0) {
        dir[0] = '/';
        dir[1] = 0;
        base[0] = 0;
        return;
    }
    for (i = n - 1; i >= 0; i--) {
        if (path[i] == '/') {
            int dn = i ? i : 1;
            int bn = n - i;
            vfs_memcpy(dir, path, (size_t)dn);
            dir[dn] = 0;
            if (bn > VFS_NAME_MAX)
                bn = VFS_NAME_MAX;
            vfs_memcpy(base, path + i + 1, (size_t)bn);
            base[bn ? bn - 1 : 0] = 0;
            return;
        }
    }
    dir[0] = '/';
    dir[1] = 0;
    base[0] = 0;
}
static inline void *vfs_path_inode(const void *path)
{
    void *dentry = *(void **)((char *)path + PATH_DENTRY);
    return dentry ? vfs_dentry_inode(dentry) : 0;
}

/* 输出缓冲 */
static int vfs_out_reset(void)
{
    unsigned long fl = vfs_lock_irqsave(&g_out_lock);
    if (g_out)
        g_kfree(g_out);
    g_out = 0;
    g_out_len = 0;
    g_out_pos = 0;
    g_out_cap = 0;
    vfs_unlock_irqrestore(&g_out_lock, fl);
    return 0;
}
static int vfs_out_append(const char *s, unsigned int n)
{
    if (!s || !n)
        return 0;
    if (n > 0xffffffffU - g_out_len - 1)
        return -VFS_ENOMEM;
    {
        unsigned int need = g_out_len + n + 1;
        if (need > g_out_cap) {
            unsigned int cap = g_out_cap ? g_out_cap : 256;
            char *np;
            while (cap < need) {
                if (cap > 0x7fffffffU) {
                    cap = need;
                    break;
                }
                cap <<= 1;
            }
            np = (char *)g_kmalloc(cap, VFS_GFP_KERNEL);
            if (!np)
                return -VFS_ENOMEM;
            if (g_out && g_out_len)
                vfs_memcpy(np, g_out, g_out_len);
            if (g_out)
                g_kfree(g_out);
            g_out = np;
            g_out_cap = cap;
        }
    }
    vfs_memcpy(g_out + g_out_len, s, n);
    g_out_len += n;
    g_out[g_out_len] = 0;
    return 0;
}
static inline int vfs_out_str(const char *s) { return vfs_out_append(s, (unsigned int)vfs_strlen(s)); }
static int vfs_out_int(unsigned int v)
{
    char b[16];
    int i = 15;
    b[i] = 0;
    if (!v) {
        b[--i] = '0';
    } else {
        while (v && i > 0) {
            b[--i] = (char)('0' + (v % 10));
            v /= 10;
        }
    }
    return vfs_out_str(b + i);
}

/* 规则表 */
static int vfs_rule_add_child(struct vfs_state *st, const char *name,
                             const char *new_path, void *target_inode,
                             u32 flags, u32 uid_start, u32 uid_end,
                             u32 deny_start, u32 deny_end, int pending,
                             u32 backing_type)
{
    struct vfs_child *c, *nc;
    char *nn, *nr;
    unsigned long fl;
    int ret = 0;
    nn = vfs_strdup(name);
    nr = new_path ? vfs_strdup(new_path) : 0;
    nc = (struct vfs_child *)g_kmalloc(sizeof(*nc), VFS_GFP_KERNEL);
    if (nc)
        vfs_memset(nc, 0, sizeof(*nc));
    fl = vfs_lock_irqsave(&g_rule_lock);
    for (c = st->children; c; c = c->next) {
        if (vfs_name_eq(name, (unsigned int)vfs_strlen(name), c->name) &&
            c->uid_start == uid_start && c->uid_end == uid_end)
            break;
    }
    if (c) {
        c->flags = flags;
        c->active = 1;
        c->uid_start = uid_start;
        c->uid_end = uid_end;
        c->deny_start = deny_start;
        c->deny_end = deny_end;
        c->target_inode = target_inode;
        c->backing_type = backing_type;
        c->pending = pending;
        if (!(c->new_path && new_path && !vfs_strcmp(c->new_path, new_path))) {
            c->new_path = nr;   /* 旧字符串保留 */
            nr = 0;
        }
    } else if (g_child_total >= VFS_MAX_TOTAL) {
        ret = -VFS_ENOSPC;
    } else if (nc && nn) {
        nc->name = nn;
        nc->new_path = nr;
        nc->target_inode = target_inode;
        nc->backing_type = backing_type;
        nc->pending = pending;
        nc->flags = flags;
        nc->uid_start = uid_start;
        nc->uid_end = uid_end;
        nc->deny_start = deny_start;
        nc->deny_end = deny_end;
        nc->active = 1;
        nc->next = st->children;
        st->children = nc;
        nc = 0;
        nn = 0;
        nr = 0;
        g_child_total++;
    } else {
        ret = -VFS_ENOMEM;
    }
    vfs_unlock_irqrestore(&g_rule_lock, fl);
    if (nc)
        g_kfree(nc);
    if (nn)
        g_kfree(nn);
    if (nr)
        g_kfree(nr);
    return ret;
}

/* 卸载 gate：阻止新 hook，等待在途 hook */
static int vfs_gate_enter(void)
{
    unsigned long fl = vfs_lock_irqsave(&g_gate_lock);
    int ret = 0;
    if (g_finalizing || g_paused)
        ret = -VFS_EIO;
    else
        g_inflight++;
    vfs_unlock_irqrestore(&g_gate_lock, fl);
    return ret;
}
static void vfs_gate_leave(void)
{
    unsigned long fl = vfs_lock_irqsave(&g_gate_lock);
    if (g_inflight > 0)
        g_inflight--;
    vfs_unlock_irqrestore(&g_gate_lock, fl);
}
static void vfs_gate_close(void)
{
    unsigned long fl = vfs_lock_irqsave(&g_gate_lock);
    g_finalizing = 1;
    vfs_unlock_irqrestore(&g_gate_lock, fl);
}
static unsigned long vfs_dentry_lock(void *dentry)
{
    if (!dentry || !g_spin_lock)
        return 0;
    return g_spin_lock((void *)((char *)dentry + D_LOCK));
}
static void vfs_dentry_unlock(void *dentry, unsigned long fl)
{
    if (dentry && g_spin_unlock)
        g_spin_unlock((void *)((char *)dentry + D_LOCK), fl);
}
static void *vfs_dops_orig_of(void *op)
{
    int i;
    if (!op || op == (void *)g_dops_null)
        return 0;
    for (i = 0; i < VFS_DOP_MAX; i++)
        if (g_dops_table[i].orig && op == (void *)g_dops_table[i].ops)
            return g_dops_table[i].orig;
    return 0;
}
static int vfs_dops_is_ours(void *op)
{
    return op == (void *)g_dops_null || vfs_dops_orig_of(op) != 0;
}
/* 取或建 fake d_op；调用方持 g_dops_lock。 */
static void *vfs_dops_fake_for(void *orig)
{
    int i;
    for (i = 0; i < VFS_DOP_MAX; i++)
        if (g_dops_table[i].orig == orig)
            return (void *)g_dops_table[i].ops;
    for (i = 0; i < VFS_DOP_MAX; i++) {
        if (!g_dops_table[i].orig) {
            g_dops_table[i].orig = orig;
            vfs_memcpy(g_dops_table[i].ops, orig, VFS_DOP_BYTES);
            ((void **)g_dops_table[i].ops)[0] = (void *)vfs_d_revalidate;
            ((void **)g_dops_table[i].ops)[1] = (void *)vfs_d_weak_revalidate;
            return (void *)g_dops_table[i].ops;
        }
    }
    return 0;
}
/* 给 dentry 挂 d_op；1=已挂，0=未处理。 */
static int vfs_dops_attach(struct vfs_state *st, void *dentry,
                          const char *name, unsigned int len)
{
    void *orig, *fake;
    unsigned long fl, df;
    u32 f;
    int explicit_child, arbitrary, ours;
    struct vfs_dops_ref *ref;
    if (!dentry || !st || !name || !len || !g_dops_ok || !g_lockref_get)
        return 0;
    orig = *(void **)((char *)dentry + D_OP);
    if (vfs_dops_is_ours(orig))
        return 1;
    explicit_child = vfs_child_any(st, name, len);
    arbitrary = !explicit_child && st->is_dir && vfs_state_has_entry(st);
    if (!explicit_child && !arbitrary)
        return 0;
    /* 非显式子项：记录名字，删除规则/卸载时按父目录+名字恢复 d_op。 */
    if (arbitrary && !vfs_extra_name_track(st, name)) {
        if (!g_dops_logged) {
            g_dops_logged = 1;
            printk("VirtualFileSystem: 额外名表满，跳过重查\n");
        }
        return 0;
    }
    ref = (struct vfs_dops_ref *)g_kmalloc(sizeof(*ref), VFS_GFP_KERNEL);
    if (!ref)
        return 0;
    g_lockref_get((struct lockref *)((char *)dentry + D_LOCK));
    fl = vfs_lock_irqsave(&g_dops_lock);
    orig = *(void **)((char *)dentry + D_OP);
    ours = vfs_dops_is_ours(orig);
    if (ours || g_dops_closed)
        goto out;
    fake = orig ? vfs_dops_fake_for(orig) : (void *)g_dops_null;
    if (!fake) {
        if (!g_dops_logged) {
            g_dops_logged = 1;
            printk("VirtualFileSystem: d_op 表满，跳过重查 (%px)\n", orig);
        }
        goto out;
    }
    df = vfs_dentry_lock(dentry);
    *(void **)((char *)dentry + D_OP) = fake;
    f = *(u32 *)((char *)dentry + D_FLAGS);
    *(u32 *)((char *)dentry + D_FLAGS) =
        f | DCACHE_OP_REVALIDATE | DCACHE_OP_WEAK_REVALIDATE;
    ref->dentry = dentry;
    ref->next = g_dops_refs;
    g_dops_refs = ref;
    vfs_dentry_unlock(dentry, df);
    vfs_unlock_irqrestore(&g_dops_lock, fl);
    return 1;
out:
    vfs_unlock_irqrestore(&g_dops_lock, fl);
    g_dput((struct dentry *)dentry);
    g_kfree(ref);
    return ours;
}
static void vfs_dops_detach_dentry(void *dentry)
{
    void *op, *orig;
    unsigned long fl, df;
    u32 f;
    struct vfs_dops_ref *ref = 0, **pp;
    if (!dentry)
        return;
    fl = vfs_lock_irqsave(&g_dops_lock);
    op = *(void **)((char *)dentry + D_OP);
    if (!vfs_dops_is_ours(op)) {
        vfs_unlock_irqrestore(&g_dops_lock, fl);
        return;
    }
    orig = vfs_dops_orig_of(op);
    df = vfs_dentry_lock(dentry);
    f = *(u32 *)((char *)dentry + D_FLAGS);
    f &= ~(DCACHE_OP_REVALIDATE | DCACHE_OP_WEAK_REVALIDATE);
    if (orig && ((void **)orig)[0])
        f |= DCACHE_OP_REVALIDATE;
    if (orig && ((void **)orig)[1])
        f |= DCACHE_OP_WEAK_REVALIDATE;
    *(u32 *)((char *)dentry + D_FLAGS) = f;
    *(void **)((char *)dentry + D_OP) = orig;
    for (pp = &g_dops_refs; *pp; pp = &(*pp)->next) {
        if ((*pp)->dentry == dentry) {
            ref = *pp;
            *pp = ref->next;
            break;
        }
    }
    vfs_dentry_unlock(dentry, df);
    vfs_unlock_irqrestore(&g_dops_lock, fl);
    if (ref) {
        g_dput((struct dentry *)dentry);
        g_kfree(ref);
    }
}
static void vfs_dops_detach_name(void *pdentry, const char *name)
{
    struct {
        u32 hash;
        u32 len;
        const u8 *name;
    } q;
    struct dentry *d;
    if (!pdentry || !name || !name[0] || !g_d_hash_lookup)
        return;
    q.hash = 0;
    q.len = (u32)vfs_strlen(name);
    q.name = (const u8 *)name;
    d = (struct dentry *)g_d_hash_lookup(pdentry, &q);
    if (d && (unsigned long)d < (unsigned long)-4095) {
        vfs_dops_detach_dentry(d);
        g_dput(d);
    }
}
/* clear/卸载前按 state 里记录的显式子项名恢复 d_op。 */
static void vfs_dops_detach_state(struct vfs_state *st)
{
    void *pd;
    struct vfs_child *c;
    struct vfs_extra_name *a;
    if (!st || !st->inode || !g_d_find_alias)
        return;
    pd = (void *)g_d_find_alias((struct inode *)st->inode);
    if (!pd)
        return;
    for (c = st->children; c; c = c->next)
        if (c->name && c->name[0])
            vfs_dops_detach_name(pd, c->name);
    for (a = st->extra_names; a; a = a->next)
        if (a->name && a->name[0])
            vfs_dops_detach_name(pd, a->name);
    g_dput((struct dentry *)pd);
}
static void vfs_dops_detach_all(void)
{
    struct vfs_dops_ref *list, *r;
    unsigned long fl;
    fl = vfs_lock_irqsave(&g_dops_lock);
    list = g_dops_refs;
    g_dops_refs = 0;
    vfs_unlock_irqrestore(&g_dops_lock, fl);
    while (list) {
        r = list;
        list = r->next;
        vfs_dops_detach_dentry(r->dentry);
        g_dput((struct dentry *)r->dentry);
        g_kfree(r);
    }
}
static void vfs_dops_close(void)
{
    unsigned long fl = vfs_lock_irqsave(&g_dops_lock);
    g_dops_closed = 1;
    vfs_unlock_irqrestore(&g_dops_lock, fl);
}
static void vfs_dops_init(void)
{
    vfs_memset(g_dops_table, 0, sizeof(g_dops_table));
    vfs_memset(g_dops_null, 0, sizeof(g_dops_null));
    ((void **)g_dops_null)[0] = (void *)vfs_d_revalidate;
    ((void **)g_dops_null)[1] = (void *)vfs_d_weak_revalidate;
    g_dops_refs = 0;
    g_dops_closed = 0;
    g_dops_logged = 0;
    g_dops_ok = 0;
}
/* 用 /dev 与 /dev/null 校验 D_PARENT/D_OP/D_SB；失败则只保留冷 lookup。 */
static void vfs_dops_probe(void)
{
    struct vfs_path pp, pn;
    void *dp, *dc, *op, *sb;
    vfs_memset(&pp, 0, sizeof(pp));
    vfs_memset(&pn, 0, sizeof(pn));
    if (!g_kern_path || !g_path_put)
        return;
    if (g_kern_path("/dev", 0, &pp) || g_kern_path("/dev/null", 0, &pn)) {
        if (pp.dentry)
            g_path_put(&pp);
        if (pn.dentry)
            g_path_put(&pn);
        printk("VirtualFileSystem: d_op 探测跳过（路径）\n");
        return;
    }
    dp = pp.dentry;
    dc = pn.dentry;
    op = dc ? *(void **)((char *)dc + D_OP) : 0;
    sb = dc ? *(void **)((char *)dc + D_SB) : 0;
    if (!dp || !dc ||
        *(void **)((char *)dc + D_PARENT) != dp ||
        !*(void **)((char *)dc + D_INODE)) {
        printk("VirtualFileSystem: d_op 探测失败，重查禁用\n");
    } else if (!sb || (unsigned long)sb < 0xffff000000000000UL) {
        printk("VirtualFileSystem: d_op 探测 sb 错误，重查禁用\n");
    } else if (op && (unsigned long)op < 0xffff000000000000UL) {
        printk("VirtualFileSystem: d_op 探测 op 错误=%px，重查禁用\n", op);
    } else {
        g_dops_ok = 1;
        printk("VirtualFileSystem: d_op 探测通过 (op=%px)\n", op);
    }
    g_path_put(&pp);
    g_path_put(&pn);
}
/* RCU 路径统一退回 ref-walk；strong 只在 ref 下查 state。 */
static int vfs_d_weak_revalidate(void *dentry, unsigned int flags)
{
    (void)dentry;
    (void)flags;
    return -VFS_ECHILD;
}
/* 子项跨 UID 重查 */
static int vfs_d_revalidate(void *dentry, unsigned int flags)
{
    void *op, *orig, *parent, *pinode;
    struct vfs_state *st;
    const char *name;
    unsigned int len;
    int g, managed = 0;
    if (!dentry)
        return 1;
    op = *(void **)((char *)dentry + D_OP);
    if (!vfs_dops_is_ours(op))
        return 1;
    __sync_synchronize();
    orig = vfs_dops_orig_of(op);
    g = vfs_gate_enter();
    if (g)
        goto delegate;
    if (!g_active || g_internal) {
        vfs_gate_leave();
        goto delegate;
    }
    parent = *(void **)((char *)dentry + D_PARENT);
    if (!parent || parent == dentry) {
        vfs_gate_leave();
        goto delegate;
    }
    pinode = *(void **)((char *)parent + D_INODE);
    st = vfs_state_get(pinode);
    if (!vfs_state_ok(st, pinode) || !st->active) {
        vfs_gate_leave();
        goto delegate;
    }
    name = vfs_dentry_name(dentry);
    len = vfs_dentry_namelen(dentry);
    if (name && len) {
        u32 cflags;
        u32 uid = (u32)current_uid();
        /* 命中当前 UID 的规则（hide/merge/replace）或存在合并规则时重查；
         * 只有 hide 且当前 UID 不在作用域时，真实视图可以继续走缓存。 */
        if (!vfs_child_flags(st, name, len, uid, &cflags)) {
            managed = 1;
        } else if (vfs_child_any_nonhide(st, name, len)) {
            managed = 1;
        } else if (st->is_dir && vfs_state_has_entry(st)) {
            /* 非显式子项：只有缓存 view 与当前 UID 的 backing 不一致才重查。 */
            char dpath[VFS_PATH_MAX];
            void *dinode = *(void **)((char *)dentry + D_INODE);
            struct vfs_state *cst = dinode ? vfs_state_get(dinode) : 0;
            int uid_entry = (vfs_entry_copy(st, uid, dpath, sizeof(dpath)) == 0);
            if (!dinode) {
                /* 负 dentry：匹配 UID 需重查后端；root 的真实负 dentry 有效。 */
                managed = uid_entry;
            } else if (cst && cst->synthetic && cst->new_path) {
                const char *ap = cst->new_path;
                int same = 0;
                if (uid_entry) {
                    int dn = (int)vfs_strlen(dpath);
                    same = (int)vfs_strlen(ap) == dn + 1 + (int)len &&
                           !vfs_strncmp(ap, dpath, (size_t)dn) &&
                           ap[dn] == '/' &&
                           !vfs_strncmp(ap + dn + 1, name, len);
                }
                managed = !same;
            } else {
                /* 真实正子项：匹配 UID 应走后端；root/无条目保持真实视图。 */
                managed = uid_entry;
            }
        }
    }
    vfs_gate_leave();
    if (managed)
        return 0;
delegate:
    if (orig) {
        void *fn = ((void **)orig)[0];
        if (fn)
            return ((int (*)(void *, unsigned int))fn)(dentry, flags);
    }
    return 1;
}

/* 命名空间 mutation 保护 */
static int vfs_mut_virtual_inode(void *inode)
{
    struct vfs_state *st;
    if (!inode)
        return 0;
    st = vfs_state_get(inode);
    if (!vfs_state_ok(st, inode) || !st->active)
        return 0;
    return st->synthetic || st->new_path;
}
static int vfs_mut_rule_name(struct vfs_state *st, void *dentry)
{
    const char *name;
    unsigned int len;
    struct vfs_child *c;
    unsigned long fl;
    int hit = 0;
    if (!st || !dentry)
        return 0;
    name = vfs_dentry_name(dentry);
    len = vfs_dentry_namelen(dentry);
    if (!name || !len)
        return 0;
    fl = vfs_lock_irqsave(&g_rule_lock);
    for (c = st->children; c; c = c->next)
        if (c->active && vfs_name_eq(name, len, c->name)) {
            hit = 1;
            break;
        }
    vfs_unlock_irqrestore(&g_rule_lock, fl);
    return hit;
}
/* 父 state 仅含文件子项（真实目录）时，名字才允许透传。 */
static int vfs_mut_parent(void *dir, void *dentry)
{
    struct vfs_state *st;
    if (!dir)
        return 0;
    st = vfs_state_get(dir);
    if (!vfs_state_ok(st, dir) || !st->active)
        return 0;
    if (st->synthetic || (st->is_dir && st->new_path))
        return 1;
    if (vfs_mut_rule_name(st, dentry)) {
        const char *name = vfs_dentry_name(dentry);
        unsigned int len = vfs_dentry_namelen(dentry);
        if (!vfs_child_pending(st, name, len))
            return 1;
    }
    if (dentry && vfs_mut_virtual_inode(vfs_dentry_inode(dentry)))
        return 1;
    return 0;
}
static void vfs_mut_create(hook_fargs3_t *a, void *u)
{
    int g;
    (void)u;
    if (a->skip_origin && (long)a->ret < 0)
        return;
    g = vfs_gate_enter();
    if (g) {
        a->skip_origin = 1;
        a->ret = (uint64_t)(long)g;
        return;
    }
    if (vfs_mut_parent((void *)a->arg0, (void *)a->arg1)) {
        a->skip_origin = 1;
        a->ret = (uint64_t)(long)-VFS_EPERM;
    }
    vfs_gate_leave();
}
static void vfs_mut_link(hook_fargs3_t *a, void *u)
{
    int g;
    (void)u;
    if (a->skip_origin && (long)a->ret < 0)
        return;
    g = vfs_gate_enter();
    if (g) {
        a->skip_origin = 1;
        a->ret = (uint64_t)(long)g;
        return;
    }
    if (vfs_mut_virtual_inode(vfs_dentry_inode((void *)a->arg0)) ||
        vfs_mut_parent((void *)a->arg1, (void *)a->arg2)) {
        a->skip_origin = 1;
        a->ret = (uint64_t)(long)-VFS_EPERM;
    }
    vfs_gate_leave();
}
static void vfs_mut_remove(hook_fargs2_t *a, void *u)
{
    int g;
    (void)u;
    if (a->skip_origin && (long)a->ret < 0)
        return;
    g = vfs_gate_enter();
    if (g) {
        a->skip_origin = 1;
        a->ret = (uint64_t)(long)g;
        return;
    }
    if (vfs_mut_parent((void *)a->arg0, (void *)a->arg1)) {
        a->skip_origin = 1;
        a->ret = (uint64_t)(long)-VFS_EPERM;
    }
    vfs_gate_leave();
}
static void vfs_mut_rename(hook_fargs5_t *a, void *u)
{
    int g;
    (void)u;
    if (a->skip_origin && (long)a->ret < 0)
        return;
    g = vfs_gate_enter();
    if (g) {
        a->skip_origin = 1;
        a->ret = (uint64_t)(long)g;
        return;
    }
    if (vfs_mut_parent((void *)a->arg0, (void *)a->arg1) ||
        vfs_mut_parent((void *)a->arg2, (void *)a->arg3)) {
        a->skip_origin = 1;
        a->ret = (uint64_t)(long)-VFS_EPERM;
    }
    vfs_gate_leave();
}
static void vfs_mut_mkdir(hook_fargs3_t *a, void *u)
{
    vfs_mut_create(a, u);
}
static void vfs_mut_symlink(hook_fargs3_t *a, void *u)
{
    vfs_mut_create(a, u);
}
static void vfs_mut_mknod(hook_fargs4_t *a, void *u)
{
    int g;
    (void)u;
    if (a->skip_origin && (long)a->ret < 0)
        return;
    g = vfs_gate_enter();
    if (g) {
        a->skip_origin = 1;
        a->ret = (uint64_t)(long)g;
        return;
    }
    if (vfs_mut_parent((void *)a->arg0, (void *)a->arg1)) {
        a->skip_origin = 1;
        a->ret = (uint64_t)(long)-VFS_EPERM;
    }
    vfs_gate_leave();
}
static void vfs_xattr_before(hook_fargs4_t *a, unsigned int dentry_arg)
{
    struct vfs_state *st;
    struct vfs_entry *e;
    struct dentry *d;
    int g;
    a->local.data0 = 0;
    a->local.data1 = 0;
    d = (struct dentry *)a->args[dentry_arg];
    if (!d)
        return;
    st = vfs_state_get(vfs_dentry_inode(d));
    if (!vfs_state_ok(st, vfs_dentry_inode(d)) || !st->active)
        return;
    if (a->skip_origin && (long)a->ret < 0)
        return;
    g = vfs_gate_enter();
    if (g) {
        a->skip_origin = 1;
        a->ret = (uint64_t)(long)g;
        return;
    }
    a->local.data0 = 1;
    e = vfs_entry_select(st, (u32)current_uid());
    if (e && e->bdentry)
        a->args[dentry_arg] = (uint64_t)e->bdentry;
}
static void vfs_xattr_after(hook_fargs4_t *a, void *u)
{
    (void)u;
    if (a->local.data0) {
        /* data0=2 为 xattr 写；读 hook 的 data1 是脏数据，不能读。 */
        if (a->local.data0 == 2 && a->local.data1) {
            void *mnt = (void *)a->local.data1;
            a->local.data1 = 0;
            if (g_mnt_drop_write)
                g_mnt_drop_write(mnt);
        }
        a->local.data1 = 0;
        a->local.data0 = 0;
        vfs_gate_leave();
    }
}
static void vfs_xattr_get(hook_fargs4_t *a, void *u)
{
    (void)u;
    vfs_xattr_before(a, 0);
}
static void vfs_xattr_list(hook_fargs3_t *a, void *u)
{
    (void)u;
    vfs_xattr_before(a, 0);
}
/* xattr 写：同 sb 复用外层写引用，跨 sb 加取源 mount 写引用。 */
static int vfs_xattr_write_entry(struct vfs_state *st, struct dentry *d,
                                struct vfs_entry **out, int *need_write)
{
    struct vfs_entry *e;
    struct vfs_state *bst;
    void *bi;
    if (!st || !d || !out || !need_write)
        return -VFS_EOPNOTSUPP;
    *need_write = 0;
    e = vfs_entry_select(st, (u32)current_uid());
    if (!e || !e->backing || !e->bdentry || e->backing == st->inode)
        return -VFS_EOPNOTSUPP;
    if (vfs_dentry_sb(d) != vfs_dentry_sb(e->bdentry)) {
        if (!e->bmnt || !g_mnt_want_write || !g_mnt_drop_write)
            return -VFS_EOPNOTSUPP;
        *need_write = 1;
    }
    bi = vfs_dentry_inode(e->bdentry);
    if (!bi || bi == st->inode)
        return -VFS_EOPNOTSUPP;
    bst = vfs_state_get(bi);
    if (bst && vfs_state_ok(bst, bi) && bst->active)
        return -VFS_ELOOP;
    *out = e;
    return 0;
}
static void vfs_xattr_write_before(hook_fargs5_t *a, int setting)
{
    struct vfs_entry *e = 0;
    struct vfs_state *st;
    struct dentry *d;
    const char *name;
    void *inode;
    int g, r, need_write = 0;
    a->local.data0 = 0;
    a->local.data1 = 0;
    d = (struct dentry *)a->args[0];
    if (!d)
        return;
    inode = vfs_dentry_inode(d);
    st = vfs_state_get(inode);
    if (!vfs_state_ok(st, inode) || !st->active)
        return;
    if (a->skip_origin && (long)a->ret < 0)
        return;
    name = (const char *)a->args[1];
    if (!name)
        return;
    g = vfs_gate_enter();
    if (g) {
        a->skip_origin = 1;
        a->ret = (uint64_t)(long)g;
        return;
    }
    r = vfs_xattr_write_entry(st, d, &e, &need_write);
    if (r) {
        vfs_gate_leave();
        a->skip_origin = 1;
        a->ret = (uint64_t)(long)r;
        return;
    }
    /* cap_convert_nscap 只按虚拟 inode 的 sb 转换；跨 sb 不再转发。 */
    if (setting && !vfs_strcmp(name, "security.capability") &&
        vfs_dentry_sb(d) != vfs_dentry_sb(e->bdentry)) {
        vfs_gate_leave();
        a->skip_origin = 1;
        a->ret = (uint64_t)(long)-VFS_EOPNOTSUPP;
        return;
    }
    if (need_write) {
        r = g_mnt_want_write(e->bmnt);
        if (r) {
            vfs_gate_leave();
            a->skip_origin = 1;
            a->ret = (uint64_t)(long)r;
            return;
        }
        a->local.data1 = (uint64_t)e->bmnt;
    }
    a->local.data0 = 2;
    a->args[0] = (uint64_t)e->bdentry;
}
static void vfs_xattr_set(hook_fargs5_t *a, void *u)
{
    (void)u;
    vfs_xattr_write_before(a, 1);
}
static void vfs_xattr_remove(hook_fargs2_t *a, void *u)
{
    (void)u;
    vfs_xattr_write_before((hook_fargs5_t *)a, 0);
}
static int vfs_mut_install(void)
{
    static const char *const names[VFS_MUT_HOOKS] = {
        "security_inode_create", "security_inode_link",
        "security_inode_unlink", "security_inode_symlink",
        "security_inode_mkdir", "security_inode_rmdir",
        "security_inode_mknod", "security_inode_rename",
        "vfs_getxattr", "listxattr", "vfs_setxattr", "vfs_removexattr",
    };
    static const int counts[VFS_MUT_HOOKS] = {
        3, 3, 2, 3, 3, 2, 4, 5, 4, 3, 5, 2
    };
    static void *const befores[VFS_MUT_HOOKS] = {
        (void *)vfs_mut_create, (void *)vfs_mut_link,
        (void *)vfs_mut_remove, (void *)vfs_mut_symlink,
        (void *)vfs_mut_mkdir, (void *)vfs_mut_remove,
        (void *)vfs_mut_mknod, (void *)vfs_mut_rename,
        (void *)vfs_xattr_get, (void *)vfs_xattr_list,
        (void *)vfs_xattr_set, (void *)vfs_xattr_remove,
    };
    static void *const afters[VFS_MUT_HOOKS] = {
        0, 0, 0, 0, 0, 0, 0, 0,
        (void *)vfs_xattr_after, (void *)vfs_xattr_after,
        (void *)vfs_xattr_after, (void *)vfs_xattr_after,
    };
    int i;
    if (g_mut_ready)
        return 0;
    for (i = 0; i < VFS_MUT_HOOKS; i++) {
        void *t = (void *)kallsyms_lookup_name(names[i]);
        int rc;
        if (!t) {
            printk("VirtualFileSystem: 缺少 hook 目标 %s\n", names[i]);
            goto fail;
        }
        rc = (int)hook_wrap(t, counts[i], befores[i], afters[i], 0);
        if (rc) {
            printk("VirtualFileSystem: hook_wrap %s 失败 %d\n", names[i], rc);
            goto fail;
        }
        g_mut_targets[i] = t;
        g_mut_befores[i] = befores[i];
        g_mut_afters[i] = afters[i];
        g_mut_count = i + 1;
    }
    g_mut_ready = 1;
    printk("VirtualFileSystem: 保护 hook 已安装（mutation + xattr）\n");
    return 0;
fail:
    for (i = 0; i < g_mut_count; i++)
        hook_unwrap_remove(g_mut_targets[i], g_mut_befores[i],
                           g_mut_afters[i], 1);
    g_mut_count = 0;
    return -VFS_ENOSYS;
}
static void vfs_mut_uninstall(void)
{
    int i;
    for (i = 0; i < g_mut_count; i++)
        hook_unwrap_remove(g_mut_targets[i], g_mut_befores[i],
                           g_mut_afters[i], 1);
    g_mut_count = 0;
    g_mut_ready = 0;
}
static struct dentry *vfs_lookup_gate(struct inode *dir, struct dentry *dentry,
                                     unsigned int flags)
{
    struct dentry *r;
    if (vfs_gate_enter())
        return (struct dentry *)(long)(-VFS_EIO);
    r = vfs_lookup(dir, dentry, flags);
    vfs_gate_leave();
    return r;
}
static int vfs_getattr_gate(const void *path, void *stat, u32 mask, unsigned int qflags)
{
    int r;
    if (vfs_gate_enter())
        return -VFS_EIO;
    r = vfs_getattr(path, stat, mask, qflags);
    vfs_gate_leave();
    return r;
}
static int vfs_open_gate(struct inode *inode, struct file *file)
{
    int r;
    if (vfs_gate_enter())
        return -VFS_EIO;
    r = vfs_open(inode, file);
    vfs_gate_leave();
    return r;
}
static int vfs_release_gate(struct inode *inode, struct file *file)
{
    int r;
    if (vfs_gate_enter())
        return 0;
    r = vfs_release(inode, file);
    vfs_gate_leave();
    return r;
}
static long vfs_read_gate(struct file *file, char __user *buf, size_t count, long *ppos)
{
    long r;
    if (vfs_gate_enter())
        return -VFS_EIO;
    r = vfs_read(file, buf, count, ppos);
    vfs_gate_leave();
    return r;
}
static long vfs_write_gate(struct file *file, const char __user *buf, size_t count, long *ppos)
{
    long r;
    if (vfs_gate_enter())
        return -VFS_EIO;
    r = vfs_write(file, buf, count, ppos);
    vfs_gate_leave();
    return r;
}
static long vfs_llseek_gate(struct file *file, long off, int whence)
{
    long r;
    if (vfs_gate_enter())
        return -VFS_EIO;
    r = vfs_llseek(file, off, whence);
    vfs_gate_leave();
    return r;
}
static int vfs_iterate_gate(struct file *file, void *ctx)
{
    int r;
    if (vfs_gate_enter())
        return -VFS_EIO;
    r = vfs_iterate(file, ctx);
    vfs_gate_leave();
    return r;
}
static int vfs_mmap_gate(struct file *file, void *vma)
{
    int r;
    if (vfs_gate_enter())
        return -VFS_EIO;
    r = vfs_mmap(file, vma);
    vfs_gate_leave();
    return r;
}
static void vfs_release_entry_backings(struct vfs_state *st)
{
    struct vfs_entry *e;
    if (!st)
        return;
    for (e = st->entries; e; e = e->next) {
        if (e->backing) {
            g_iput((struct inode *)e->backing);
            e->backing = 0;
        }
        if (e->bdentry) {
            struct vfs_path p = { e->bmnt, e->bdentry };
            g_path_put(&p);
            e->bmnt = e->bdentry = 0;
        }
    }
}
static int vfs_permission_gate(struct inode *inode, int mask)
{
    struct vfs_state *st;
    int r;
    if (mask & 0x80)  /* MAY_NOT_BLOCK：RCU walk 需重试 */
        return -VFS_ECHILD;
    if (vfs_gate_enter())
        return -VFS_EIO;
    st = vfs_state_get(inode);
    if (!vfs_state_ok(st, inode) || !st->active) {
        r = -VFS_EIO;
    } else {
        u32 uid = (u32)current_uid();
        struct vfs_entry *e = vfs_entry_select(st, uid);
        if (e && e->backing)
            r = g_generic_permission(e->backing, mask);
        else if (st->backing)
            r = g_generic_permission(st->backing, mask);
        else
            r = g_generic_permission(inode, mask);
    }
    vfs_gate_leave();
    return r;
}
/* permission2：挂载点不参与，按后端 inode 校验。 */
static int vfs_permission2_gate(void *mnt, struct inode *inode, int mask)
{
    (void)mnt;
    return vfs_permission_gate(inode, mask);
}
static int vfs_setattr_gate(struct dentry *dentry, void *attr)
{
    struct vfs_state *st;
    struct vfs_entry *e;
    struct vfs_path p;
    u32 valid;
    long long size;
    int r;
    if (!dentry || !attr)
        return -VFS_EOPNOTSUPP;
    st = vfs_state_get(vfs_dentry_inode(dentry));
    if (!vfs_state_ok(st, vfs_dentry_inode(dentry)) || !st->active)
        return -VFS_EOPNOTSUPP;
    valid = *(u32 *)attr;
    if (valid & ~VFS_ATTR_META_OK)
        return -VFS_EOPNOTSUPP;
    if (!(valid & (VFS_ATTR_MODE | VFS_ATTR_UID | VFS_ATTR_GID | VFS_ATTR_SIZE |
                   VFS_ATTR_ATIME | VFS_ATTR_MTIME | VFS_ATTR_CTIME |
                   VFS_ATTR_TOUCH)))
        return 0;
    e = vfs_entry_select(st, (u32)current_uid());
    if (!e || !e->bmnt || !e->bdentry || e->backing == st->inode) {
        void *fn = st->orig_iop ? vfs_slot(st->orig_iop, IOP_SETATTR) : 0;
        if (!fn)
            return -VFS_EOPNOTSUPP;
        if (vfs_gate_enter())
            return -VFS_EIO;
        r = ((int (*)(struct dentry *, void *))fn)(dentry, attr);
        vfs_gate_leave();
        return r;
    }
    if (vfs_gate_enter())
        return -VFS_EIO;
    if (valid & VFS_ATTR_SIZE && !(valid & (VFS_ATTR_MODE | VFS_ATTR_UID |
                                           VFS_ATTR_GID | VFS_ATTR_ATIME |
                                           VFS_ATTR_MTIME | VFS_ATTR_CTIME |
                                           VFS_ATTR_TOUCH))) {
        size = *(long long *)((char *)attr + 16);   /* iattr::ia_size */
        if (size < 0) {
            vfs_gate_leave();
            return -VFS_EINVAL;
        }
        p.mnt = e->bmnt;
        p.dentry = e->bdentry;
        r = g_vfs_truncate(&p, size);
        vfs_gate_leave();
        return r;
    }
    if (!g_down_write || !g_up_write ||
        (!g_notify_change && !g_notify_change2)) {
        vfs_gate_leave();
        return -VFS_EOPNOTSUPP;
    }
    g_down_write((char *)e->backing + INODE_RWSEM);
    if (g_notify_change2)
        r = g_notify_change2(e->bmnt, e->bdentry, attr, 0);
    else
        r = g_notify_change(e->bdentry, attr, 0);
    g_up_write((char *)e->backing + INODE_RWSEM);
    vfs_gate_leave();
    return r;
}
static int vfs_setattr_gate2(void *mnt, struct dentry *dentry, void *attr)
{
    (void)mnt;
    return vfs_setattr_gate(dentry, attr);
}
/* delayed_call：移交重写后的 symlink 字符串。 */
struct vfs_delayed_call {
    void (*fn)(void *);
    void *arg;
};
static inline int vfs_is_err_ptr(const void *p)
{
    return (unsigned long)p >= (unsigned long)-4095UL;
}
static void vfs_put_link_buf(void *p)
{
    if (p)
        g_kfree(p);
}
/* 相对 symlink 按 backing 目录解析；失败保留原串。 */
static const char *vfs_link_absolute(struct vfs_entry *e, const char *target,
                                    void *done)
{
    struct vfs_delayed_call *dc = (struct vfs_delayed_call *)done;
    struct vfs_path p;
    char *pbuf, *parent, *slash, *out;
    size_t plen, tlen, total, pos;
    int need_slash;
    if (!e || !e->bmnt || !e->bdentry || !target || !target[0] ||
        target[0] == '/' || !dc || !g_d_path)
        return target;
    p.mnt = e->bmnt;
    p.dentry = e->bdentry;
    pbuf = (char *)g_kmalloc(VFS_LINK_PATH_MAX, VFS_GFP_KERNEL);
    if (!pbuf)
        return target;
    parent = g_d_path(&p, pbuf, VFS_LINK_PATH_MAX);
    if (vfs_is_err_ptr(parent) || !parent) {
        g_kfree(pbuf);
        return target;
    }
    plen = vfs_strlen(parent);
    tlen = vfs_strlen(target);
    slash = 0;
    for (pos = 0; pos < plen; pos++)
        if (parent[pos] == '/')
            slash = parent + pos;
    if (!slash || !tlen) {
        g_kfree(pbuf);
        return target;
    }
    *slash = 0;
    plen = (size_t)(slash - parent);
    if (plen == 0) {
        parent[0] = '/';
        parent[1] = 0;
        plen = 1;
    }
    need_slash = !(plen == 1 && parent[0] == '/');
    total = plen + (need_slash ? 1 : 0) + tlen + 1;
    if (total > VFS_LINK_BUF_MAX) {
        g_kfree(pbuf);
        return target;
    }
    out = (char *)g_kmalloc(total, VFS_GFP_KERNEL);
    if (!out) {
        g_kfree(pbuf);
        return target;
    }
    vfs_memcpy(out, parent, plen);
    pos = plen;
    if (need_slash)
        out[pos++] = '/';
    vfs_memcpy(out + pos, target, tlen + 1);
    /* backing get_link 可能持有返回页/字符串。 */
    if (dc->fn)
        dc->fn(dc->arg);
    dc->fn = vfs_put_link_buf;
    dc->arg = out;
    g_kfree(pbuf);
    return out;
}
static const char *vfs_get_link(struct dentry *dentry, struct inode *inode,
                               void *done)
{
    struct vfs_state *st;
    struct vfs_entry *e;
    const char *r;
    if (!dentry)
        return (const char *)(long)(-VFS_ECHILD);   /* RCU walk：让内核重试 */
    if (!inode || vfs_dentry_inode(dentry) != inode || !g_vfs_get_link) {
        return (const char *)(long)(-VFS_EOPNOTSUPP);
    }
    st = vfs_state_get(inode);
    if (!vfs_state_ok(st, inode) || !st->active) {
        return (const char *)(long)(-VFS_EIO);
    }
    e = vfs_entry_select(st, (u32)current_uid());
    if (!e || !e->bdentry) {
        return (const char *)(long)(-VFS_EOPNOTSUPP);
    }
    if (vfs_gate_enter())
        return (const char *)(long)(-VFS_EIO);
    r = g_vfs_get_link(e->bdentry, done);
    if (r && !vfs_is_err_ptr(r) && r[0] != '/')
        r = vfs_link_absolute(e, r, done);
    vfs_gate_leave();
    return r;
}
static void vfs_install_link(struct vfs_state *st)
{
    void *fn = 0;
    if (!st || !st->fake_iop)
        return;
    if (g_vfs_get_link &&
        (vfs_inode_mode(st->inode) & VFS_S_IFMT) == VFS_S_IFLNK &&
        (st->synthetic || vfs_state_has_entry_backing(st)))
        fn = (void *)vfs_get_link;
    else if (st->orig_iop)
        fn = vfs_slot(st->orig_iop, IOP_GET_LINK);
    vfs_setslot(st->fake_iop, IOP_GET_LINK, fn);
}
static void vfs_install_permission(struct vfs_state *st)
{
    void *fn = 0, *fn2 = 0;
    int backed;
    if (!st || !st->fake_iop)
        return;
    backed = st->synthetic || vfs_state_has_entry_backing(st);
    if (st->orig_iop) {
        fn = vfs_slot(st->orig_iop, IOP_PERMISSION);
        fn2 = vfs_slot(st->orig_iop, IOP_PERMISSION2);
    }
    if (backed && g_generic_permission) {
        fn = (void *)vfs_permission_gate;
        if (fn2)
            fn2 = (void *)vfs_permission2_gate;
        /* IOP_FASTPERM 会让 do_inode_permission 绕过 i_op。 */
        *(u16 *)((char *)st->inode + INODE_OPFLAGS) &= ~IOP_FASTPERM;
    }
    vfs_setslot(st->fake_iop, IOP_PERMISSION, fn);
    vfs_setslot(st->fake_iop, IOP_PERMISSION2, fn2);
    if (backed) {
        /* size 走 backing vfs_truncate；mode/uid/gid/times 走 notify_change。 */
        vfs_setslot(st->fake_iop, IOP_SETATTR, (void *)vfs_setattr_gate);
        vfs_setslot(st->fake_iop, IOP_SETATTR2, (void *)vfs_setattr_gate2);
    } else if (st->orig_iop) {
        vfs_setslot(st->fake_iop, IOP_SETATTR, vfs_slot(st->orig_iop, IOP_SETATTR));
        vfs_setslot(st->fake_iop, IOP_SETATTR2, vfs_slot(st->orig_iop, IOP_SETATTR2));
    }
}
static void vfs_install_dir_ops(struct vfs_state *st)
{
    void *inode = st->inode;
    void *orig_iop = vfs_inode_iop(inode);
    void *orig_fop = vfs_inode_fop(inode);
    void *fake_iop = 0, *fake_fop = 0;
    st->is_dir = 1;
    if (!st->fake_iop) {
        fake_iop = vfs_dup_ops(orig_iop, IOP_SLOTS, IOP_ALLOC_SLOTS);
        if (!fake_iop)
            return;
        vfs_setslot(fake_iop, IOP_LOOKUP, (void *)vfs_lookup_gate);
        st->orig_iop = orig_iop;
        st->fake_iop = fake_iop;
    }
    vfs_install_permission(st);
    vfs_install_link(st);
    vfs_inode_set_iop(inode, st->fake_iop);
    if (!st->fake_fop) {
        fake_fop = vfs_dup_ops(orig_fop, FOP_SLOTS, FOP_ALLOC_SLOTS);
        if (!fake_fop)
            return;
        vfs_setslot(fake_fop, FOP_ITERATE, (void *)vfs_iterate_gate);
        vfs_setslot(fake_fop, FOP_ITERATE_SHARED, (void *)vfs_iterate_gate);
        vfs_setslot(fake_fop, FOP_OPEN, (void *)vfs_open_gate);
        vfs_setslot(fake_fop, FOP_RELEASE, (void *)vfs_release_gate);
        st->orig_fop = orig_fop;
        st->fake_fop = fake_fop;
    }
    vfs_inode_set_fop(inode, st->fake_fop);
}
static void vfs_install_file_ops(struct vfs_state *st)
{
    void *inode = st->inode;
    void *orig_iop = vfs_inode_iop(inode);
    void *orig_fop = vfs_inode_fop(inode);
    void *fake_iop = 0, *fake_fop = 0;
    if (!st->fake_iop) {
        fake_iop = vfs_dup_ops(orig_iop, IOP_SLOTS, IOP_ALLOC_SLOTS);
        if (!fake_iop)
            return;
        vfs_setslot(fake_iop, (int)g_iop_getattr, (void *)vfs_getattr_gate);
        st->orig_iop = orig_iop;
        st->fake_iop = fake_iop;
    }
    vfs_install_permission(st);
    vfs_install_link(st);
    vfs_inode_set_iop(inode, st->fake_iop);
    if (!st->fake_fop) {
        fake_fop = vfs_dup_ops(orig_fop, FOP_SLOTS, FOP_ALLOC_SLOTS);
        if (!fake_fop)
            return;
        vfs_setslot(fake_fop, FOP_OPEN, (void *)vfs_open_gate);
        vfs_setslot(fake_fop, FOP_RELEASE, (void *)vfs_release_gate);
        vfs_setslot(fake_fop, FOP_READ, (void *)vfs_read_gate);
        vfs_setslot(fake_fop, FOP_WRITE, (void *)vfs_write_gate);
        vfs_setslot(fake_fop, FOP_LLSEEK, (void *)vfs_llseek_gate);
        vfs_setslot(fake_fop, FOP_MMAP, (void *)vfs_mmap_gate);
        vfs_setslot(fake_fop, FOP_READ_ITER, (void *)vfs_read_iter);
        vfs_setslot(fake_fop, FOP_WRITE_ITER, (void *)vfs_write_iter);
        vfs_setslot(fake_fop, FOP_FSYNC, (void *)vfs_fsync);
        vfs_setslot(fake_fop, FOP_IOCTL, (void *)vfs_ioctl);
        vfs_setslot(fake_fop, FOP_COMPAT_IOCTL, (void *)vfs_compat_ioctl);
        vfs_setslot(fake_fop, FOP_SPLICE_READ, (void *)vfs_splice_read);
        vfs_setslot(fake_fop, FOP_SPLICE_WRITE, (void *)vfs_splice_write);
        vfs_setslot(fake_fop, FOP_FALLOCATE, (void *)vfs_fallocate);
        vfs_setslot(fake_fop, FOP_COPY_FILE_RANGE, (void *)vfs_copy_file_range);
        vfs_setslot(fake_fop, FOP_POLL, (void *)vfs_poll);
        vfs_setslot(fake_fop, FOP_FLUSH, (void *)vfs_flush);
        vfs_setslot(fake_fop, FOP_FADVISE, (void *)vfs_fadvise);
        vfs_setslot(fake_fop, FOP_SENDPAGE, (void *)vfs_sendpage);
        vfs_setslot(fake_fop, FOP_CLONE_FILE_RANGE, 0);
        vfs_setslot(fake_fop, 0, 0);   /* KPM 不是 struct module */
        st->orig_fop = orig_fop;
        st->fake_fop = fake_fop;
    }
    vfs_inode_set_fop(inode, st->fake_fop);
}
static void vfs_release_synthetic(struct vfs_state *st)
{
    if (!st || !st->synthetic)
        return;
    vfs_dops_detach_state(st);
    vfs_extra_name_free(st);
    if (st->inode) {
        if (g_d_find_alias && g_d_invalidate) {
            struct dentry *d = g_d_find_alias((struct inode *)st->inode);
            if (d) {
                g_d_invalidate(d);
                g_dput(d);
            }
        }
    }
    if (st->new_dir_file) {
        g_fput((struct file *)st->new_dir_file);
        st->new_dir_file = 0;
    }
    st->active = 0;
    /* 保留 inode/synthetic 到 evict；fd 关闭后才回收。 */
    if (!st->inode) {
        st->synthetic = 0;
        st->fake_iop = 0;
        st->fake_fop = 0;
    }
}
static void vfs_release_synthetic_for(void *parent_inode, const char *name,
                                     unsigned int len)
{
    int i;
    if (!parent_inode || !name || !len)
        return;
    for (i = 0; i < VFS_HASH; i++) {
        struct vfs_state *st;
        for (st = g_states[i]; st; st = st->next) {
            if (st->synthetic && st->parent_inode == parent_inode &&
                vfs_name_eq(name, len, st->name))
                vfs_release_synthetic(st);
        }
    }
}
static void vfs_drop_dentry(void *pdentry, const char *name)
{
    struct {
        u32 hash;
        u32 len;
        const u8 *name;
    } q;
    struct dentry *d;
    if (!pdentry || !g_d_hash_lookup || !g_d_invalidate)
        return;
    q.hash = 0;
    q.len = (u32)vfs_strlen(name);
    q.name = (const u8 *)name;
    d = (struct dentry *)g_d_hash_lookup(pdentry, &q);
    if (d && (unsigned long)d < (unsigned long)-4095) {
        vfs_dops_detach_dentry(d);
        g_d_invalidate(d);
        g_dput(d);
    }
}
static int vfs_internal_kern_path(const char *p, unsigned int flags, struct vfs_path *out);
static int vfs_rule_cycle_check(const char *original_path, const char *new_path)
{
    struct vfs_path tp, bp;
    void *ti = 0, *bi = 0;
    int ret = 0;
    vfs_memset(&tp, 0, sizeof(tp));
    vfs_memset(&bp, 0, sizeof(bp));
    if (!vfs_internal_kern_path(original_path, VFS_LOOKUP_FOLLOW, &tp))
        ti = vfs_path_inode(&tp);
    if (!vfs_internal_kern_path(new_path, VFS_LOOKUP_FOLLOW, &bp))
        bi = vfs_path_inode(&bp);
    if (ti && bi && ti == bi) {
        ret = -VFS_EINVAL;                 /* 自指向 */
    } else if (bi) {
        struct vfs_state *bs = vfs_state_get(bi);
        if (bs && bs->active && bs->new_path)
            ret = -VFS_EINVAL;             /* backing 也是重定向目标 */
    }
    if (ti)
        g_path_put(&tp);
    if (bi)
        g_path_put(&bp);
    return ret;
}
/* 探测 getattr 槽 */
static void vfs_probe_gat(struct vfs_state *st, struct vfs_path *tp)
{
    void **fi;
    unsigned char kst[256];
    int q;
    if (g_gat_fixed || !st || !st->fake_iop || !st->orig_iop || !tp)
        return;
    fi = (void **)st->fake_iop;
    /* 清默认槽，避免 probe 总命中。 */
    fi[g_iop_getattr] = ((void **)st->orig_iop)[g_iop_getattr];
    for (q = 1; q < IOP_SLOTS; q++) {
        void *saved = fi[q];
        unsigned int before = g_getattr_calls;
        fi[q] = (void *)vfs_getattr;
        vfs_memset(kst, 0, sizeof(kst));
        g_vfs_getattr(tp, kst, 0x7ff, 0);
        fi[q] = saved;
        if (g_getattr_calls != before) {
            g_iop_getattr = (unsigned int)q;
            g_gat_fixed = 1;
            fi[q] = (void *)vfs_getattr;
            printk("VirtualFileSystem: gat 槽探测 = %d\n", q);
            return;
        }
    }
    fi[g_iop_getattr] = (void *)vfs_getattr;
    g_gat_fixed = 1;
}
/* 内部路径解析，禁用重定向 */
static int vfs_internal_kern_path(const char *p, unsigned int flags, struct vfs_path *out)
{
    int err;
    /* 解析路径时禁用自身 lookup 重定向。 */
    g_internal++;
    err = g_kern_path(p, flags, out);
    g_internal--;
    return err;
}
static void vfs_target_install(void *tinode, const char *original_path, const char *new_path,
                              u32 flags, u32 uid_start, u32 uid_end,
                              u32 deny_start, u32 deny_end, struct vfs_path *tp,
                              void *sb_hint)
{
    struct vfs_state *st;
    struct vfs_entry *ne, *e;
    const char *old_new_path;
    char *old_entry_path = 0;
    void *old_entry_file = 0;
    unsigned long efl;
    u32 mode;
    if (!tinode)
        return;
    mode = vfs_inode_mode(tinode);
    st = vfs_state_get(tinode);
    if (!st)
        st = vfs_state_create(tinode, 1);
    if (!st)
        return;
    if (!st->active) {
        /* inode 地址复用：重建 ops */
        st->fake_iop = 0;
        st->fake_fop = 0;
        st->orig_iop = 0;
        st->orig_fop = 0;
        st->is_dir = 0;
        st->replace_dir = 0;
        st->synthetic = 0;
        vfs_extra_name_free(st);
        for (e = st->entries; e; e = e->next) {
            if (e->bfile) {
                g_fput((struct file *)e->bfile);
                e->bfile = 0;
            }
        }
        if (st->new_dir_file) {
            g_fput((struct file *)st->new_dir_file);
            st->new_dir_file = 0;
        }
    }
    st->active = 1;
    st->synthetic = 0;
    if (tp)
        st->sb = vfs_path_sb(tp);
    else if (sb_hint)
        st->sb = sb_hint;
    old_new_path = st->new_path;
    efl = vfs_lock_irqsave(&g_rule_lock);
    for (e = st->entries; e; e = e->next)
        if (e->uid_start == uid_start && e->uid_end == uid_end)
            break;
    if (e) {
        old_entry_path = e->new_path;
        old_entry_file = e->bfile;
    }
    vfs_unlock_irqrestore(&g_rule_lock, efl);
    ne = vfs_entry_add(st, new_path, uid_start, uid_end, deny_start, deny_end);
    if (!(old_new_path && new_path && !vfs_strcmp(old_new_path, new_path)))
        st->new_path = vfs_strdup(new_path);   /* 旧字符串保留 */
    if (!st->dir_path || vfs_strcmp(st->dir_path, original_path))
        st->dir_path = vfs_strdup(original_path);
    st->is_dir = ((mode & VFS_S_IFMT) == VFS_S_IFDIR);
    st->replace_dir = st->is_dir && !!(flags & VFS_FLAG_REPLACE);
    if (st->is_dir) {
        if (st->new_dir_file && (!old_new_path || vfs_strcmp(old_new_path, new_path))) {
            g_fput((struct file *)st->new_dir_file);
            st->new_dir_file = 0;
        }
        if (!st->new_dir_file)
            st->new_dir_file = g_filp_open(new_path,
                                        VFS_O_RDONLY | VFS_O_DIRECTORY | VFS_O_LARGEFILE, 0);
        if (st->new_dir_file && (unsigned long)st->new_dir_file >= (unsigned long)-4095)
            st->new_dir_file = 0;
        /* 每个 UID 条目单独打开后端目录，列目录按当前 UID 取用。 */
        if (ne && new_path &&
            !(old_entry_path && !vfs_strcmp(old_entry_path, new_path))) {
            void *nf = g_filp_open(new_path,
                                   VFS_O_RDONLY | VFS_O_DIRECTORY | VFS_O_LARGEFILE, 0);
            if (nf && (unsigned long)nf >= (unsigned long)-4095)
                nf = 0;
            efl = vfs_lock_irqsave(&g_rule_lock);
            ne->bfile = nf;
            vfs_unlock_irqrestore(&g_rule_lock, efl);
            if (old_entry_file)
                g_fput((struct file *)old_entry_file);
        }
        vfs_install_dir_ops(st);
    } else {
        vfs_install_file_ops(st);
        if (tp)
            vfs_probe_gat(st, tp);
    }
}
static int vfs_activate_pending(struct vfs_state *st, const char *name, unsigned int len,
                               struct vfs_child_snap *cs, void *tinode,
                               const char *original_path)
{
    struct vfs_rule *r;
    if (cs->backing_type &&
        (vfs_inode_mode(tinode) & VFS_S_IFMT) != cs->backing_type)
        return 0;
    vfs_target_install(tinode, original_path, cs->new_path, cs->flags,
                      cs->uid_start, cs->uid_end, cs->deny_start, cs->deny_end,
                      0, st->sb);
    vfs_child_set_target(st, name, len, cs->uid_start, cs->uid_end, tinode);
    for (r = g_rules; r; r = r->next) {
        if (!r->active || vfs_strcmp(r->original_path, original_path) ||
            r->uid_start != cs->uid_start || r->uid_end != cs->uid_end)
            continue;
        if (r->inode)
            g_iput((struct inode *)r->inode);
        r->inode = g_igrab ? (void *)g_igrab((struct inode *)tinode) : tinode;
        r->pending = 0;
        break;
    }
    return 1;
}
static int vfs_add_rule_body(const char *original_path, const char *new_path, u32 flags,
                            u32 uid_start, u32 uid_end,
                            u32 deny_start, u32 deny_end)
{
    char dir[VFS_PATH_MAX];
    char base[VFS_NAME_MAX];
    struct vfs_path pp;
    void *pinode, *tinode = 0, *pinode_ref;
    struct vfs_state *pst;
    u32 backing_type = 0;
    int err;
    int had_rule = 0;
    int target_dir = 0;
    int pending = 0;
    unsigned long fl;
    if (!vfs_path_valid(original_path))
        return -VFS_EINVAL;
    /* 保命底线：/proc/self 及其子路径完全禁入。 */
    if (!vfs_strncmp(original_path, "/proc/self", 10) &&
        (original_path[10] == 0 || original_path[10] == '/'))
        return -VFS_EINVAL;
    if (flags & VFS_FLAG_HIDE) {
        struct vfs_path tp;
        vfs_memset(&tp, 0, sizeof(tp));
        if (vfs_internal_kern_path(original_path, VFS_LOOKUP_FOLLOW, &tp))
            pending = 1;
        else
            g_path_put(&tp);
    }
    if (!(flags & VFS_FLAG_HIDE)) {
        struct vfs_path ap;
        void *ai;
        int ae;
        if (!vfs_path_valid(new_path))
            return -VFS_EINVAL;
        vfs_memset(&ap, 0, sizeof(ap));
        ae = vfs_internal_kern_path(new_path, VFS_LOOKUP_FOLLOW, &ap);
        if (ae)
            return ae;
        ai = vfs_path_inode(&ap);
        if (!ai) {
            g_path_put(&ap);
            return -VFS_ENOENT;
        }
        backing_type = vfs_inode_mode(ai) & VFS_S_IFMT;
        g_path_put(&ap);
    }
    if (g_rule_count >= VFS_MAX_RULES) {
        printk("VirtualFileSystem: 规则数达上限\n");
        return -VFS_ENOSPC;
    }
    if (g_str_bytes >= VFS_MAX_STRING_BYTES) {
        printk("VirtualFileSystem: 字符串预算耗尽 (%lu 字节)\n", g_str_bytes);
        return -VFS_ENOSPC;
    }
    if (!(flags & VFS_FLAG_HIDE)) {
        int cc = vfs_rule_cycle_check(original_path, new_path);
        if (cc) {
            printk("VirtualFileSystem: 拒绝环 %s -> %s\n", original_path, new_path);
            return cc;
        }
    }
    {
        struct vfs_rule *old;
        for (old = g_rules; old; old = old->next) {
            if (!vfs_strcmp(old->original_path, original_path))
                had_rule = 1;
            if (old->active && !vfs_strcmp(old->original_path, original_path) &&
                old->uid_start == uid_start && old->uid_end == uid_end) {
                old->active = 0;
                if (g_rule_count > 0) g_rule_count--;
                break;
            }
        }
    }
    vfs_split_path(original_path, dir, base);
    if (!base[0])
        return -VFS_EINVAL;
    vfs_memset(&pp, 0, sizeof(pp));
    err = g_kern_path(dir, VFS_LOOKUP_FOLLOW | VFS_LOOKUP_DIRECTORY, &pp);
    if (err) {
        printk("VirtualFileSystem: 父目录不存在: %s (%d)\n", dir, err);
        return err;
    }
    pinode = vfs_path_inode(&pp);
    if (!pinode) {
        g_path_put(&pp);
        return -VFS_ENOENT;
    }
    /* 安装 hook 前解析并 pin 真实 target；同一 original_path 共享 target inode。 */
    if (!(flags & VFS_FLAG_HIDE)) {
        struct vfs_rule *er;
        for (er = g_rules; er; er = er->next)
            if (!vfs_strcmp(er->original_path, original_path) && er->inode)
                break;
        if (er) {
            tinode = er->inode;
            vfs_target_install(tinode, original_path, new_path, flags,
                              uid_start, uid_end, deny_start, deny_end, 0,
                              vfs_path_sb(&pp));
            if (g_igrab)
                tinode = (void *)g_igrab((struct inode *)tinode);
            /* merge/replace 目录：清掉加规则前已缓存的正子项，避免旧视图命中。 */
            if (g_shrink_dcache_parent && g_d_find_alias && tinode &&
                (vfs_inode_mode(tinode) & VFS_S_IFMT) == VFS_S_IFDIR) {
                struct dentry *td = g_d_find_alias((struct inode *)tinode);
                if (td) {
                    g_shrink_dcache_parent(td);
                    g_dput(td);
                }
            }
        } else {
            struct vfs_path tp;
            vfs_memset(&tp, 0, sizeof(tp));
            if (!vfs_internal_kern_path(original_path, VFS_LOOKUP_FOLLOW, &tp)) {
                void *ti = vfs_path_inode(&tp);
                if (ti) {
                    struct vfs_state *tst = vfs_state_get(ti);
                    /* 缓存 synthetic 不算真实 target，original_path 仍按缺失处理。 */
                    if (tst && tst->synthetic)
                        ti = 0;
                }
                if (ti) {
                    vfs_target_install(ti, original_path, new_path, flags,
                                      uid_start, uid_end, deny_start, deny_end, &tp,
                                      vfs_path_sb(&pp));
                    tinode = g_igrab ? (void *)g_igrab((struct inode *)ti) : ti;
                    if (!tinode)
                        tinode = ti;
                    if (g_shrink_dcache_parent &&
                        (vfs_inode_mode(ti) & VFS_S_IFMT) == VFS_S_IFDIR)
                        g_shrink_dcache_parent((struct dentry *)tp.dentry);
                }
                g_path_put(&tp);
            }
        }
    }
    if (!tinode)
        pending = 1;
    if (tinode)
        target_dir = ((vfs_inode_mode(tinode) & VFS_S_IFMT) == VFS_S_IFDIR);
    /* merge/replace：target 与 backing 类型必须一致（文件↔文件 / 目录↔目录） */
    if (tinode && !(flags & VFS_FLAG_HIDE) && backing_type &&
        backing_type != (vfs_inode_mode(tinode) & VFS_S_IFMT)) {
        printk("VirtualFileSystem: 类型不一致: %s\n", original_path);
        g_path_put(&pp);
        g_iput((struct inode *)tinode);
        return -VFS_EINVAL;
    }
    pst = vfs_state_get(pinode);
    if (!pst)
        pst = vfs_state_create(pinode, 1);
    if (!pst) {
        g_path_put(&pp);
        if (tinode)
            g_iput((struct inode *)tinode);
        return -VFS_ENOMEM;
    }
    if (!pst->active) {
        pst->fake_iop = 0;
        pst->fake_fop = 0;
        pst->orig_iop = 0;
        pst->orig_fop = 0;
        pst->is_dir = 0;
        pst->replace_dir = 0;
        pst->synthetic = 0;
    }
    pst->active = 1;
    pst->synthetic = 0;
    /* 父目录状态记录自身路径，供保护名单按完整路径判断。 */
    if (!pst->dir_path || vfs_strcmp(pst->dir_path, dir))
        pst->dir_path = vfs_strdup(dir);
    {
        void *mnt = *(void **)((char *)&pp + PATH_MNT);
        if (mnt) {
            void *sb = *(void **)((char *)mnt + 8); /* 4.19 mnt_sb */
            if ((unsigned long)sb >= 0xffff000000000000UL)
                pst->sb = sb;
            else
                pst->sb = 0;
        }
    }
    vfs_rule_add_child(pst, base, (flags & VFS_FLAG_HIDE) ? 0 : new_path,
                      tinode, flags, uid_start, uid_end, deny_start, deny_end,
                      pending, backing_type);
    vfs_install_dir_ops(pst);
    if (!(flags & VFS_FLAG_HIDE) && pp.dentry) {
        vfs_dops_detach_dentry(pp.dentry);
        g_d_invalidate((struct dentry *)pp.dentry);
    }
    /* 规则变更后丢弃 dentry 缓存，下次查找重选条目。 */
    if ((had_rule && !target_dir) || (flags & VFS_FLAG_HIDE) || !tinode)
        vfs_drop_dentry(*(void **)((char *)&pp + PATH_DENTRY), base);
    pinode_ref = g_igrab ? (void *)g_igrab((struct inode *)pinode) : pinode;
    if (!pinode_ref)
        pinode_ref = pinode;
    g_path_put(&pp);
    {
        struct vfs_rule *r;
        /* 复用同 original_path 的 inactive rule，避免 add/del 循环增长。 */
        for (r = g_rules; r; r = r->next)
            if (!r->active && !vfs_strcmp(r->original_path, original_path))
                break;
        if (r) {
            char *old_r = r->new_path;
            if (r->inode)
                g_iput((struct inode *)r->inode);
            if (r->pinode)
                g_iput((struct inode *)r->pinode);
            if (flags & VFS_FLAG_HIDE)
                r->new_path = 0;
            else if (!old_r || vfs_strcmp(old_r, new_path))
                r->new_path = vfs_strdup(new_path);
            r->flags = flags;
            r->uid_start = uid_start;
            r->uid_end = uid_end;
            r->deny_start = deny_start;
            r->deny_end = deny_end;
            r->inode = tinode;
            r->pinode = pinode_ref;
            r->pending = 0;
            r->active = 1;
        } else {
            if (g_rule_total >= VFS_MAX_TOTAL) {
                printk("VirtualFileSystem: 规则表满\n");
                if (tinode)
                    g_iput((struct inode *)tinode);
                if (pinode_ref)
                    g_iput((struct inode *)pinode_ref);
                return -VFS_ENOSPC;
            }
            r = (struct vfs_rule *)g_kmalloc(sizeof(*r), VFS_GFP_KERNEL);
            if (!r) {
                if (tinode)
                    g_iput((struct inode *)tinode);
                if (pinode_ref)
                    g_iput((struct inode *)pinode_ref);
                return -VFS_ENOMEM;
            }
            vfs_memset(r, 0, sizeof(*r));
            r->original_path = vfs_strdup(original_path);
            r->new_path = (flags & VFS_FLAG_HIDE) ? 0 : vfs_strdup(new_path);
            r->flags = flags;
            r->uid_start = uid_start;
            r->uid_end = uid_end;
            r->deny_start = deny_start;
            r->deny_end = deny_end;
            r->inode = tinode;
            r->pinode = pinode_ref;
            r->active = 1;
            g_rule_total++;
            fl = vfs_lock_irqsave(&g_rule_lock);
            r->next = g_rules;
            g_rules = r;
            vfs_unlock_irqrestore(&g_rule_lock, fl);
        }
        g_rule_count++;
    }
    return 0;
}
static int vfs_rule_ready(const char *original_path, const char *new_path, u32 flags)
{
    struct vfs_path tp, bp;
    void *ti, *bi;
    int ok = 0, tgot = 0, bgot = 0;
    vfs_memset(&tp, 0, sizeof(tp));
    vfs_memset(&bp, 0, sizeof(bp));
    if (vfs_internal_kern_path(original_path, VFS_LOOKUP_FOLLOW, &tp))
        goto out;
    tgot = 1;
    ti = vfs_path_inode(&tp);
    if (!ti)
        goto out;
    if ((flags & VFS_FLAG_HIDE) || !new_path) {
        ok = (flags & VFS_FLAG_HIDE) != 0;
        goto out;
    }
    if (vfs_internal_kern_path(new_path, VFS_LOOKUP_FOLLOW, &bp))
        goto out;
    bgot = 1;
    bi = vfs_path_inode(&bp);
    ok = bi && ((vfs_inode_mode(ti) & VFS_S_IFMT) ==
                (vfs_inode_mode(bi) & VFS_S_IFMT));
out:
    if (tgot)
        g_path_put(&tp);
    if (bgot)
        g_path_put(&bp);
    return ok;
}
static void vfs_unbind_rule(struct vfs_rule *r, u32 uid_start, u32 uid_end,
                           u32 deny_start, u32 deny_end, int uid_filter);
/* 扫描线程借用首次写入规则的凭据，避免以内核上下文解析用户路径。 */
static void vfs_pending_cred_get(void)
{
    if (!g_pending_cred && g_prepare_cred)
        g_pending_cred = g_prepare_cred(current);
}
static int vfs_pending_rule_add(const char *original_path, const char *new_path,
                               u32 flags, u32 uid_start, u32 uid_end,
                               u32 deny_start, u32 deny_end)
{
    struct vfs_rule *r, *reuse = 0;
    char *sp, *ap = 0;
    int active = 0;
    unsigned long fl;
    sp = vfs_strdup(original_path);
    if (!sp)
        return -VFS_ENOMEM;
    if (!(flags & VFS_FLAG_HIDE)) {
        ap = vfs_strdup(new_path);
        if (!ap) {
            vfs_str_free(&sp);
            return -VFS_ENOMEM;
        }
    }
    for (r = g_rules; r; r = r->next) {
        if (vfs_strcmp(r->original_path, original_path) ||
            r->uid_start != uid_start || r->uid_end != uid_end)
            continue;
        if (r->active) {
            active = 1;
            break;
        }
        if (!reuse)
            reuse = r;
    }
    if (!active)
        r = reuse;
    if (!r) {
        if (g_rule_total >= VFS_MAX_TOTAL) {
            vfs_str_free(&sp);
            vfs_str_free(&ap);
            return -VFS_ENOSPC;
        }
        r = (struct vfs_rule *)g_kmalloc(sizeof(*r), VFS_GFP_KERNEL);
        if (!r) {
            vfs_str_free(&sp);
            vfs_str_free(&ap);
            return -VFS_ENOMEM;
        }
        vfs_memset(r, 0, sizeof(*r));
        r->original_path = sp;
        sp = 0;
        g_rule_total++;
        fl = vfs_lock_irqsave(&g_rule_lock);
        r->next = g_rules;
        g_rules = r;
        vfs_unlock_irqrestore(&g_rule_lock, fl);
    } else {
        if (active || r->pinode || r->inode)
            vfs_unbind_rule(r, r->uid_start, r->uid_end,
                           r->deny_start, r->deny_end, 1);
        if (r->inode) {
            g_iput((struct inode *)r->inode);
            r->inode = 0;
        }
        if (r->pinode) {
            g_iput((struct inode *)r->pinode);
            r->pinode = 0;
        }
        vfs_str_free(&r->new_path);
    }
    if (!r->original_path) {
        r->original_path = sp;
        sp = 0;
    } else {
        vfs_str_free(&sp);
    }
    r->new_path = (flags & VFS_FLAG_HIDE) ? 0 : ap;
    ap = 0;
    r->flags = flags;
    r->uid_start = uid_start;
    r->uid_end = uid_end;
    r->deny_start = deny_start;
    r->deny_end = deny_end;
    r->pending = 1;
    r->active = 1;
    if (!active)
        g_rule_count++;
    vfs_str_free(&sp);
    vfs_str_free(&ap);
    return 0;
}
static int vfs_add_rule(const char *original_path, const char *new_path, u32 flags,
                       u32 uid_start, u32 uid_end,
                       u32 deny_start, u32 deny_end)
{
    int ret, cc;
    if (!vfs_path_valid(original_path))
        return -VFS_EINVAL;
    if (!vfs_strncmp(original_path, "/proc/self", 10) &&
        (original_path[10] == 0 || original_path[10] == '/'))
        return -VFS_EINVAL;
    if (!(flags & VFS_FLAG_HIDE)) {
        if (!vfs_path_valid(new_path))
            return -VFS_EINVAL;
        if (!vfs_strncmp(new_path, "/proc/self", 10) &&
            (new_path[10] == 0 || new_path[10] == '/'))
            return -VFS_EINVAL;
    }
    vfs_cmd_lock();
    if (g_update_total >= VFS_MAX_UPDATES) {
        ret = -VFS_ENOSPC;
    } else if (!vfs_rule_ready(original_path, new_path, flags)) {
        vfs_pending_cred_get();
        ret = vfs_pending_rule_add(original_path, new_path, flags, uid_start,
                                  uid_end, deny_start, deny_end);
    } else if (!(flags & VFS_FLAG_HIDE) &&
               (cc = vfs_rule_cycle_check(original_path, new_path))) {
        ret = cc;
    } else {
        ret = vfs_add_rule_body(original_path, new_path, flags, uid_start,
                               uid_end, deny_start, deny_end);
        if (ret == -VFS_ENOENT || ret == -VFS_EINVAL) {
            vfs_pending_cred_get();
            ret = vfs_pending_rule_add(original_path, new_path, flags, uid_start,
                                      uid_end, deny_start, deny_end);
        }
    }
    if (!ret)
        g_update_total++;
    vfs_cmd_unlock();
    return ret;
}
static void vfs_pending_apply(void)
{
    struct vfs_rule *r;
    const void *old;
    if (!g_active || g_unloading ||
        !g_pending_cred || !g_override_creds || !g_revert_creds)
        return;
    old = g_override_creds(g_pending_cred);
    vfs_cmd_lock();
    for (r = g_rules; r; r = r->next) {
        int cc;
        if (!r->active || !r->pending)
            continue;
        if (!vfs_rule_ready(r->original_path, r->new_path, r->flags))
            continue;
        if (!(r->flags & VFS_FLAG_HIDE) &&
            (cc = vfs_rule_cycle_check(r->original_path, r->new_path)))
            continue;
        if (vfs_add_rule_body(r->original_path, r->new_path, r->flags,
                             r->uid_start, r->uid_end,
                             r->deny_start, r->deny_end))
            vfs_pending_rule_add(r->original_path, r->new_path, r->flags,
                                r->uid_start, r->uid_end,
                                r->deny_start, r->deny_end);
    }
    vfs_cmd_unlock();
    if (old)
        g_revert_creds(old);
}
static void vfs_drop_rule_dentry(struct vfs_rule *r)
{
    char dir[VFS_PATH_MAX];
    char base[VFS_NAME_MAX];
    void *pd;
    if (!r || !r->pinode || !g_d_find_alias)
        return;
    vfs_split_path(r->original_path, dir, base);
    if (!base[0])
        return;
    pd = (void *)g_d_find_alias((struct inode *)r->pinode);
    if (pd) {
        vfs_drop_dentry(pd, base);
        g_dput((struct dentry *)pd);
    }
}
static void vfs_unbind_rule(struct vfs_rule *r, u32 uid_start, u32 uid_end,
                           u32 deny_start, u32 deny_end, int uid_filter)
{
    char dir[VFS_PATH_MAX];
    char base[VFS_NAME_MAX];
    struct vfs_state *pst, *st;
    if (!r)
        return;
    vfs_split_path(r->original_path, dir, base);
    pst = r->pinode ? vfs_state_get(r->pinode) : 0;
    st = r->inode ? vfs_state_get(r->inode) : 0;
    if (pst && base[0]) {
        struct vfs_child *c;
        unsigned int blen = (unsigned int)vfs_strlen(base);
        int any = 0;
        unsigned long fl = vfs_lock_irqsave(&g_rule_lock);
        for (c = pst->children; c; c = c->next) {
            if (!vfs_name_eq(base, blen, c->name))
                continue;
            if (!uid_filter ||
                (c->uid_start == uid_start && c->uid_end == uid_end &&
                 c->deny_start == deny_start && c->deny_end == deny_end))
                c->active = 0;
        }
        for (c = pst->children; c; c = c->next)
            if (c->active) {
                any = 1;
                break;
            }
        vfs_unlock_irqrestore(&g_rule_lock, fl);
        if (!any && pst != st && pst->inode) {
            if (pst->fake_iop)
                vfs_inode_set_iop(pst->inode, pst->orig_iop);
            if (pst->fake_fop)
                vfs_inode_set_fop(pst->inode, pst->orig_fop);
            pst->active = 0;
            pst->fake_iop = 0;
            pst->fake_fop = 0;
        }
    }
    if (!r->inode && r->pinode)
        vfs_release_synthetic_for(r->pinode, base, (unsigned int)vfs_strlen(base));
    vfs_drop_rule_dentry(r);
    if (st && !st->synthetic) {
        if (!vfs_entry_del(st, uid_start, uid_end, deny_start, deny_end, uid_filter)) {
            int children = 0;
            struct vfs_child *c;
            unsigned long fl;
            st->new_path = 0;   /* 旧字符串保留 */
            if (st->new_dir_file) {
                g_fput((struct file *)st->new_dir_file);
                st->new_dir_file = 0;
            }
            fl = vfs_lock_irqsave(&g_rule_lock);
            for (c = st->children; c; c = c->next)
                if (c->active) {
                    children = 1;
                    break;
                }
            vfs_unlock_irqrestore(&g_rule_lock, fl);
            if (!children) {
                vfs_dops_detach_state(st);
                vfs_extra_name_free(st);
                if (st->fake_iop)
                    vfs_inode_set_iop(st->inode, st->orig_iop);
                if (st->fake_fop)
                    vfs_inode_set_fop(st->inode, st->orig_fop);
                st->active = 0;
                st->fake_iop = 0;
                st->fake_fop = 0;
            }
        }
    } else if (st) {
        vfs_release_synthetic(st);
    }
}
static int vfs_del_rule_body(const char *original_path, u32 uid_start, u32 uid_end,
                            u32 deny_start, u32 deny_end, int uid_filter)
{
    struct vfs_rule *r;
    int found = 0;
    for (r = g_rules; r; r = r->next) {
        if (!r->active)
            continue;
        if (vfs_strcmp(r->original_path, original_path))
            continue;
        if (uid_filter &&
            (r->uid_start != uid_start || r->uid_end != uid_end ||
             r->deny_start != deny_start || r->deny_end != deny_end))
            continue;
        vfs_unbind_rule(r, uid_start, uid_end, deny_start, deny_end, uid_filter);
        r->active = 0;
        if (g_rule_count > 0) g_rule_count--;
        if (r->inode) {
            g_iput((struct inode *)r->inode);
            r->inode = 0;
        }
        if (r->pinode) {
            g_iput((struct inode *)r->pinode);
            r->pinode = 0;
        }
        found = 1;
    }
    return found ? 0 : -VFS_ENOENT;
}
static void vfs_sop_restore_idle(void);
static int vfs_del_rule(const char *original_path, u32 uid_start, u32 uid_end,
                       u32 deny_start, u32 deny_end, int uid_filter)
{
    int ret;
    vfs_cmd_lock();
    ret = vfs_del_rule_body(original_path, uid_start, uid_end,
                           deny_start, deny_end, uid_filter);
    vfs_sop_restore_idle();
    vfs_cmd_unlock();
    return ret;
}
static void vfs_clear_rule_body(void)
{
    struct vfs_rule *r;
    int i;
    /* 先按 state 子项摘除 d_revalidate，再让 dentry 失效。 */
    for (i = 0; i < VFS_HASH; i++) {
        struct vfs_state *st;
        for (st = g_states[i]; st; st = st->next)
            vfs_dops_detach_state(st);
    }
    for (r = g_rules; r; r = r->next)
        if (r->active)
            vfs_drop_rule_dentry(r);
    for (i = 0; i < VFS_HASH; i++) {
        struct vfs_state *st, *nx;
        for (st = g_states[i]; st; st = nx) {
            struct vfs_child *c;
            unsigned long fl = vfs_lock_irqsave(&g_rule_lock);
            nx = st->next;
            for (c = st->children; c; c = c->next) {
                c->active = 0;
                vfs_str_free(&c->new_path);
            }
            vfs_unlock_irqrestore(&g_rule_lock, fl);
            if (!st->synthetic && st->inode) {
                if (st->new_dir_file) {
                    g_fput((struct file *)st->new_dir_file);
                    st->new_dir_file = 0;
                }
                if (st->fake_iop)
                    vfs_inode_set_iop(st->inode, st->orig_iop);
                if (st->fake_fop)
                    vfs_inode_set_fop(st->inode, st->orig_fop);
                st->active = 0;
                st->fake_iop = 0;
                st->fake_fop = 0;
                /* state/inode 引用留到卸载，hash 只增 */
            } else if (st->synthetic) {
                vfs_release_synthetic(st);
            }
        }
    }
    for (r = g_rules; r; r = r->next) {
        unsigned long fl = vfs_lock_irqsave(&g_rule_lock);
        if (r->active) {
            r->active = 0;
            if (g_rule_count > 0) g_rule_count--;
        }
        vfs_str_free(&r->new_path);
        vfs_unlock_irqrestore(&g_rule_lock, fl);
        if (r->inode) {
            g_iput((struct inode *)r->inode);
            r->inode = 0;
        }
        if (r->pinode) {
            g_iput((struct inode *)r->pinode);
            r->pinode = 0;
        }
    }
    vfs_dops_detach_all();
    g_update_total = 0;
    g_rule_count = 0;
}
static void vfs_wait_inflight(void);
/* quiescent 时回收 inactive state；回收期间暂停 gate。 */
static void vfs_state_reclaim(void)
{
    int i;
    unsigned long fl;
    if (g_open_count || g_synth_total)
        return;
    if (!g_state_count && !g_rule_total)
        return;
    fl = vfs_lock_irqsave(&g_gate_lock);
    g_paused = 1;
    vfs_unlock_irqrestore(&g_gate_lock, fl);
    vfs_wait_inflight();
    for (i = 0; i < VFS_HASH; i++) {
        struct vfs_state *st = g_states[i];
        struct vfs_state *prev = 0;
        while (st) {
            struct vfs_state *next = st->next;
            struct vfs_entry *e, *en;
            struct vfs_child *c, *cn;
            if (st->synthetic || st->active) {
                prev = st;
                st = next;
                continue;
            }
            if (st->inode_ref) {
                void *ref = st->inode_ref;
                st->inode_ref = 0;
                g_iput((struct inode *)ref);
            }
            if (st->backing) {
                void *b = st->backing;
                st->backing = 0;
                g_iput((struct inode *)b);
            }
            vfs_release_entry_backings(st);
            vfs_extra_name_free(st);
            if (st->new_dir_file) {
                g_fput((struct file *)st->new_dir_file);
                st->new_dir_file = 0;
            }
            for (e = st->entries; e; e = en) {
                en = e->next;
                if (e->bfile) {
                    g_fput((struct file *)e->bfile);
                    e->bfile = 0;
                }
                vfs_str_free(&e->new_path);
                g_kfree(e);
            }
            st->entries = 0;
            for (c = st->children; c; c = cn) {
                cn = c->next;
                vfs_str_free(&c->name);
                vfs_str_free(&c->new_path);
                g_kfree(c);
                if (g_child_total > 0)
                    g_child_total--;
            }
            st->children = 0;
            vfs_str_free(&st->new_path);
            vfs_str_free(&st->dir_path);
            if (prev)
                prev->next = next;
            else
                g_states[i] = next;
            if (g_state_count > 0)
                g_state_count--;
            g_kfree(st);
            st = next;
        }
    }
    /* 无在途 hook 时释放 rule 对象和路径。 */
    {
        struct vfs_rule *r = g_rules;
        g_rules = 0;
        g_rule_count = 0;
        while (r) {
            struct vfs_rule *n = r->next;
            if (r->inode) {
                g_iput((struct inode *)r->inode);
                r->inode = 0;
            }
            if (r->pinode) {
                g_iput((struct inode *)r->pinode);
                r->pinode = 0;
            }
            vfs_str_free(&r->original_path);
            vfs_str_free(&r->new_path);
            g_kfree(r);
            if (g_rule_total > 0)
                g_rule_total--;
            r = n;
        }
        g_update_total = 0;
    }
    fl = vfs_lock_irqsave(&g_gate_lock);
    g_paused = 0;
    vfs_unlock_irqrestore(&g_gate_lock, fl);
}
static void vfs_clear_rule(void)
{
    vfs_cmd_lock();
    vfs_clear_rule_body();
    vfs_sop_restore_idle();
    vfs_state_reclaim();
    vfs_cmd_unlock();
}

/* VirtualFileSystem 回调 */

/* s_op 代理：synthetic inode 跳过 fs evict */
struct vfs_sop_entry {
    void *sb;
    const void *orig;
    void *fake;
    void *pin_inode;      /* 恢复前保持 sb 存活 */
    int evict_off;
    int drop_off;
    int live;             /* 使用此代理的 synthetic 数 */
    int active;           /* fake s_op 是否已发布 */
};
static struct vfs_sop_entry g_sops[VFS_MAX_SOPS];
static int g_sop_count;
static int g_sop_building;    /* ensure 到 publish 之间的创建数 */
static int g_sop_quiescing;   /* 正在检查/更新 s_op 数组 */
static int g_sop_restore_wanted;
static struct vfs_lock g_sop_lock;
static struct vfs_sop_entry *vfs_sop_find_any(void *sb)
{
    int i;
    for (i = 0; i < g_sop_count; i++)
        if (g_sops[i].sb == sb)
            return &g_sops[i];
    return 0;
}
static struct vfs_sop_entry *vfs_sop_find(void *sb)
{
    int i;
    for (i = 0; i < g_sop_count; i++)
        if (g_sops[i].sb == sb && g_sops[i].active)
            return &g_sops[i];
    return 0;
}
static int vfs_sop_slot(const void *orig, void **candidates, int count)
{
    int i, j;
    for (i = 0; i < 32; i++) {
        void *fn = ((void **)orig)[i];
        if (!fn)
            continue;
        for (j = 0; j < count; j++)
            if (candidates[j] && fn == candidates[j])
                return i * 8;
    }
    return -1;
}
/* 64 位 CAS：避免 libatomic 的 __aarch64_cas8_*；指针自然对齐。 */
static int vfs_cas_ptr(void **p, void *old, void *newv)
{
    unsigned long expected = (unsigned long)old;
    unsigned long val;
    unsigned int fail;
    do {
        fail = 0;
        __asm__ __volatile__(
            "ldaxr %0, [%2]\n"
            "cmp %0, %3\n"
            "b.ne 1f\n"
            "stlxr %w1, %4, [%2]\n"
            "1:\n"
            : "=&r"(val), "+r"(fail)
            : "r"(p), "r"(expected), "r"((unsigned long)newv)
            : "memory");
        if (val != expected)
            return 0;
    } while (fail);
    return 1;
}
static void vfs_sop_evict(void *inode);
static void vfs_sop_call_evict(void *inode)
{
    struct vfs_state *st = vfs_state_get(inode);
    void *sb = vfs_inode_sb(inode);
    struct vfs_sop_entry *e = vfs_sop_find(sb);
    void *cur, *fn = 0;
    int off;
    if (st && st->synthetic && st->inode == inode) {
        /* synthetic inode 绝不能进入文件系统 evict。 */
        printk("VirtualFileSystem: 合成 inode 驱逐时无代理 inode=%px，泄漏\n", inode);
        return;
    }
    if (e && e->orig && e->evict_off >= 0)
        fn = ((void **)e->orig)[e->evict_off / 8];
    if (!fn && sb) {
        /* restore 前可能读到旧 fake，用当前 s_op 的 evict 槽兜底。 */
        cur = *(void **)((char *)sb + SB_SOP);
        off = cur ? vfs_sop_slot(cur, g_evict_fns, 4) : -1;
        if (off >= 0)
            fn = ((void **)cur)[off / 8];
    }
    if (!fn || fn == (void *)vfs_sop_evict) {
        printk("VirtualFileSystem: 驱逐时无原始 inode=%px，泄漏\n", inode);
        return;
    }
    ((void (*)(void *))fn)(inode);
}
static int vfs_sop_drop(void *inode)
{
    struct vfs_state *st = vfs_state_get(inode);
    void *sb = vfs_inode_sb(inode);
    struct vfs_sop_entry *e;
    void *cur, *fn = 0;
    int off;
    if (st && st->synthetic && st->inode == inode)
        return 1;
    e = vfs_sop_find(sb);
    if (e && e->orig && e->drop_off >= 0)
        fn = ((void **)e->orig)[e->drop_off / 8];
    if (!fn && sb) {
        cur = *(void **)((char *)sb + SB_SOP);
        off = cur ? vfs_sop_slot(cur, g_drop_fns, 4) : -1;
        if (off < 0 && cur) {
            int eo = vfs_sop_slot(cur, g_evict_fns, 4);
            if (eo >= 8)
                off = eo - 8;
        }
        if (off >= 0)
            fn = ((void **)cur)[off / 8];
    }
    if (!fn || fn == (void *)vfs_sop_drop)
        return 0;
    return ((int (*)(void *))fn)(inode);
}
static void vfs_sop_live_drop(void *sb)
{
    struct vfs_sop_entry *e;
    unsigned long fl;
    if (!sb)
        return;
    fl = vfs_lock_irqsave(&g_sop_lock);
    e = vfs_sop_find(sb);
    if (e && e->live > 0) {
        e->live--;
        if (e->live == 0 && !g_sop_building)
            g_sop_restore_wanted = 1;
    }
    vfs_unlock_irqrestore(&g_sop_lock, fl);
    if (g_sop_restore_wanted && g_sop_thread && g_wake_up_process)
        g_wake_up_process(g_sop_thread);
}
/* 合成 inode 驱逐处理 */
static void vfs_sop_evict(void *inode)
{
    struct vfs_state *st = vfs_state_get(inode);
    void *sb = vfs_inode_sb(inode);
    if (st && st->synthetic && st->inode == inode) {
        if (st->evicted) {
            printk("VirtualFileSystem: 重复驱逐 inode=%px st=%px\n", inode, st);
            return;
        }
        if (st->fake_iop && vfs_inode_iop(inode) != st->fake_iop) {
            printk("VirtualFileSystem: 驱逐失效 inode=%px st=%px iop=%px fake=%px\n",
                   inode, st, vfs_inode_iop(inode), st->fake_iop);
            /* 保留 live 计数：state 仍是 synthetic，禁止提前卸载代理。 */
            vfs_sop_call_evict(inode);
            return;
        }
        st->evicted = 1;
        st->active = 0;
        st->synthetic = 0;
        st->inode = 0;
        st->inode_ref = 0;
        st->fake_iop = 0;
        st->fake_fop = 0;
        if (st->backing) {
            g_iput((struct inode *)st->backing);
            st->backing = 0;
        }
        vfs_release_entry_backings(st);
        if (st->new_dir_file) {
            g_fput((struct file *)st->new_dir_file);
            st->new_dir_file = 0;
        }
        {
            void *m = vfs_inode_mapping_checked(inode);
            if (!m) {
                printk("VirtualFileSystem: 合成 inode 的 i_mapping 无效 inode=%px，跳过清理\n",
                       inode);
                if (g_synth_total > 0)
                    g_synth_total--;
                vfs_sop_live_drop(sb);
                return;
            }
            if (g_truncate_pages)
                g_truncate_pages(m);
        }
        if (g_clear_inode)
            g_clear_inode((struct inode *)inode);
        if (g_synth_total > 0)
            g_synth_total--;
        vfs_sop_live_drop(sb);
        return;
    }
    vfs_sop_call_evict(inode);
}
/* 确保 sb 的 s_op 代理 */
static int vfs_ensure_sop(void *sb, void *pin_inode)
{
    const void *orig;
    unsigned long magic;
    void *fake;
    void *pin = 0;
    unsigned long fl;
    int evict_off = -1, drop_off = -1;
    struct vfs_sop_entry *e, *any;
    if (!sb || (unsigned long)sb < 0xffff000000000000UL)
        return -VFS_EINVAL;
    if (!pin_inode || !g_igrab)
        return -VFS_EINVAL;
    if (vfs_inode_sb(pin_inode) != sb)
        return -VFS_EINVAL;
    orig = *(void **)((char *)sb + SB_SOP);
    if (!orig || (unsigned long)orig < 0xffff000000000000UL)
        return -VFS_EINVAL;
    e = vfs_sop_find(sb);
    if (e) {
        fl = vfs_lock_irqsave(&g_sop_lock);
        if (g_sop_quiescing) {
            vfs_unlock_irqrestore(&g_sop_lock, fl);
            return -VFS_EAGAIN;
        }
        e = vfs_sop_find(sb);
        if (e) {
            g_sop_building++;
            vfs_unlock_irqrestore(&g_sop_lock, fl);
            return 0;
        }
        vfs_unlock_irqrestore(&g_sop_lock, fl);
    }
    if (!g_kernfs_sops) {
        printk("VirtualFileSystem: kernfs_sops 未解析，拒绝合成 sb=%px\n", sb);
        return -VFS_EOPNOTSUPP;
    }
    if (orig == g_kernfs_sops) {
        printk("VirtualFileSystem: 拒绝 kernfs s_op sb=%px\n", sb);
        return -VFS_EOPNOTSUPP;
    }
    magic = *(unsigned long *)((char *)sb + SB_MAGIC);
    switch (magic) {
    case 0x01021994UL:  /* TMPFS */
    case 0x64626720UL:  /* DEBUGFS */
    case 0x74726163UL:  /* TRACEFS */
    case 0xcafe4a11UL:  /* BPF_FS */
    case 0x73636673UL:  /* SECURITYFS */
        printk("VirtualFileSystem: 拒绝在伪文件系统创建合成 inode magic=0x%lx\n", magic);
        return -VFS_EOPNOTSUPP;
    default:
        break;
    }
    {
        evict_off = vfs_sop_slot(orig, g_evict_fns, 4);
        drop_off = vfs_sop_slot(orig, g_drop_fns, 4);
        /* 4.19/4.19.325 的 drop 紧邻 evict；找不到 CFI thunk 时推导。 */
        if (drop_off < 0 && evict_off >= 8)
            drop_off = evict_off - 8;
        if (evict_off < 0) {
            printk("VirtualFileSystem: 未找到已知 evict_inode 槽 sb=%px，拒绝\n", sb);
            return -VFS_EOPNOTSUPP;
        }
        fake = g_kmalloc(SOP_COPY_BYTES, VFS_GFP_KERNEL);
        if (!fake)
            return -VFS_ENOMEM;
        vfs_memset(fake, 0, SOP_COPY_BYTES);
        vfs_memcpy(fake, orig, SOP_COPY_BYTES);
        ((void **)fake)[evict_off / 8] = (void *)vfs_sop_evict;
        if (drop_off >= 0)
            ((void **)fake)[drop_off / 8] = (void *)vfs_sop_drop;
        printk("VirtualFileSystem: 槽位 evict=%d drop=%d\n", evict_off, drop_off);
    }
    pin = g_igrab(pin_inode);
    if (!pin) {
        g_kfree(fake);
        return -VFS_ENOENT;
    }
    fl = vfs_lock_irqsave(&g_sop_lock);
    if (g_sop_quiescing) {
        vfs_unlock_irqrestore(&g_sop_lock, fl);
        g_kfree(fake);
        g_iput((struct inode *)pin);
        return -VFS_EAGAIN;
    }
    if (vfs_sop_find(sb)) {
        g_sop_building++;
        vfs_unlock_irqrestore(&g_sop_lock, fl);
        g_kfree(fake);
        g_iput((struct inode *)pin);
        return 0;
    }
    any = vfs_sop_find_any(sb);
    if (any && !any->active && any->fake && any->orig == orig &&
        any->live == 0) {
        /* idle restore 后复用保留的 fake 表。 */
        any->pin_inode = pin;
        any->active = 1;
        g_sop_building++;
        if (!vfs_cas_ptr((void **)((char *)sb + SB_SOP), (void *)orig,
                        any->fake)) {
            any->active = 0;
            any->pin_inode = 0;
            g_sop_building--;
            vfs_unlock_irqrestore(&g_sop_lock, fl);
            g_kfree(fake);
            g_iput((struct inode *)pin);
            printk("VirtualFileSystem: s_op 重新激活竞争失败 sb=%px\n", sb);
            return -VFS_EIO;
        }
        vfs_unlock_irqrestore(&g_sop_lock, fl);
        g_kfree(fake);
        printk("VirtualFileSystem: s_op 已重新激活 sb=%px\n", sb);
        return 0;
    }
    if (g_sop_count >= VFS_MAX_SOPS) {
        vfs_unlock_irqrestore(&g_sop_lock, fl);
        g_kfree(fake);
        g_iput((struct inode *)pin);
        return -VFS_ENOSPC;
    }
    e = &g_sops[g_sop_count];
    vfs_memset(e, 0, sizeof(*e));
    e->sb = sb;
    e->orig = orig;
    e->fake = fake;
    e->pin_inode = pin;
    e->evict_off = evict_off;
    e->drop_off = drop_off;
    e->active = 1;
    g_sop_count++;
    g_sop_building++;
    if (!vfs_cas_ptr((void **)((char *)sb + SB_SOP), (void *)orig, fake)) {
        g_sop_count--;
        g_sop_building--;
        vfs_unlock_irqrestore(&g_sop_lock, fl);
        g_kfree(fake);
        g_iput((struct inode *)pin);
        printk("VirtualFileSystem: s_op 发布竞争失败 sb=%px\n", sb);
        return -VFS_EIO;
    }
    vfs_unlock_irqrestore(&g_sop_lock, fl);
    printk("VirtualFileSystem: s_op 代理 sb=%px magic=0x%lx size=%d\n",
           sb, magic, SOP_COPY_BYTES);
    return 0;
}
/* 结束 s_op 构建 */
static void vfs_sop_build_end(void *sb, int success)
{
    struct vfs_sop_entry *e;
    unsigned long fl;
    fl = vfs_lock_irqsave(&g_sop_lock);
    if (g_sop_building > 0)
        g_sop_building--;
    if (success) {
        e = vfs_sop_find(sb);
        if (e)
            e->live++;
    }
    vfs_unlock_irqrestore(&g_sop_lock, fl);
}
/* 空闲时恢复 s_op */
static void vfs_sop_restore_idle(void)
{
    void *pins[VFS_MAX_SOPS];
    unsigned long fl;
    int i, n = 0;
    if (!g_sop_count) {
        g_sop_restore_wanted = 0;
        return;
    }
    fl = vfs_lock_irqsave(&g_sop_lock);
    g_sop_restore_wanted = 0;
    if (g_sop_building || g_synth_total) {
        vfs_unlock_irqrestore(&g_sop_lock, fl);
        return;
    }
    g_sop_quiescing = 1;
    for (i = 0; i < g_sop_count; i++) {
        struct vfs_sop_entry *e = &g_sops[i];
        if (!e->active || !e->sb || !e->orig || !e->fake || e->live)
            continue;
        if (!vfs_cas_ptr((void **)((char *)e->sb + SB_SOP),
                        e->fake, (void *)e->orig)) {
            printk("VirtualFileSystem: s_op 空闲恢复竞争失败 sb=%px\n", e->sb);
            continue;
        }
        e->active = 0;
        pins[n++] = e->pin_inode;
        e->pin_inode = 0;
        printk("VirtualFileSystem: s_op 已恢复 sb=%px\n", e->sb);
    }
    g_sop_quiescing = 0;
    vfs_unlock_irqrestore(&g_sop_lock, fl);
    for (i = 0; i < n; i++)
        if (pins[i])
            g_iput((struct inode *)pins[i]);
}
static int vfs_sop_thread_fn(void *unused)
{
    (void)unused;
    while (!g_kthread_should_stop || !g_kthread_should_stop()) {
        if (g_sop_restore_wanted) {
            g_sop_restore_wanted = 0;
            vfs_sop_restore_idle();
        }
        vfs_pending_apply();
        if (g_msleep)
            g_msleep(100);
        else
            break;
    }
    return 0;
}
static void vfs_restore_sops(void)
{
    int i;
    for (i = 0; i < g_sop_count; i++) {
        if (!g_sops[i].active)
            continue;
        if (g_sops[i].sb && g_sops[i].orig && g_sops[i].fake &&
            !vfs_cas_ptr((void **)((char *)g_sops[i].sb + SB_SOP),
                        g_sops[i].fake, (void *)g_sops[i].orig))
            printk("VirtualFileSystem: s_op 恢复竞争失败 sb=%px\n", g_sops[i].sb);
        g_sops[i].active = 0;
    }
    for (i = 0; i < g_sop_count; i++) {
        if (g_sops[i].pin_inode)
            g_iput((struct inode *)g_sops[i].pin_inode);
        g_sops[i].pin_inode = 0;
        g_sops[i].live = 0;
    }
    g_sop_count = 0;
}
static int vfs_count_live_synthetic(void)
{
    int i, n = 0;
    for (i = 0; i < VFS_HASH; i++) {
        struct vfs_state *st;
        for (st = g_states[i]; st; st = st->next)
            if (st->synthetic && st->inode)
                n++;
    }
    return n;
}
/* 等待合成 inode 退出 */
static void vfs_wait_synthetic_gone(void)
{
    int ticks = 0;
    for (;;) {
        int n = vfs_count_live_synthetic();
        if (!n)
            return;
        if ((ticks++ % 10) == 0)
            printk("VirtualFileSystem: 卸载等待合成 inode=%d\n", n);
        if (g_msleep)
            g_msleep(100);
    }
}
/* 复制 backing 的 LSM 上下文；优先 getsecctx/notifysecctx。 */
static int vfs_copy_inode_security(void *dst, void *src)
{
    if (!dst)
        return -VFS_EINVAL;
    if (!src)
        return 0;
    if (g_getsecctx && g_notifysecctx && g_release_secctx && g_getsecid) {
        void *ctx = 0;
        u32 len = 0;
        int rc = g_getsecctx(src, &ctx, &len);
        if (rc == 0 && ctx && len) {
            u32 ssid = 0, dsid = 0;
            rc = g_notifysecctx(dst, ctx, len);
            if (rc == 0) {
                g_getsecid(src, &ssid);
                g_getsecid(dst, &dsid);
                if (!ssid || ssid != dsid) {
                    printk("VirtualFileSystem: security sid 不一致 源=%u 目标=%u\n",
                           ssid, dsid);
                    rc = -VFS_EACCES;
                }
            }
            g_release_secctx(ctx, len);
            return rc;
        }
        if (ctx)
            g_release_secctx(ctx, len);
    }
    if (g_inode_getsecurity && g_inode_setsecurity) {
        void *ctx = 0;
        int n = g_inode_getsecurity(src, "selinux", &ctx, 1);
        if (n > 0 && ctx) {
            int rc = g_inode_setsecurity(dst, "selinux", ctx, (size_t)n, 0);
            g_kfree(ctx);
            return rc ? -VFS_EIO : 0;
        }
    }
    return -VFS_EOPNOTSUPP;
}

/* s_op 代理由最近的真实祖先 inode pin 住 sb。 */
static void *vfs_sb_pin_inode(void *inode)
{
    int i;
    for (i = 0; i < VFS_RECURSE_MAX && inode; i++) {
        struct vfs_state *st = vfs_state_get(inode);
        if (!st || !vfs_state_ok(st, inode) || !st->synthetic)
            return inode;
        if (!st->parent_inode)
            return 0;
        inode = st->parent_inode;
    }
    return 0;
}
static int vfs_synthetic_lookup(struct dentry *dentry, void *sb, const char *new_path,
                               u32 uid_start, u32 uid_end, u32 deny_start, u32 deny_end,
                               struct vfs_state *parent, const char *name,
                               unsigned int name_len, int seed_dir_entries)
{
    struct vfs_path rp;
    void *rinode = 0;
    void *ino;
    struct vfs_state *ist;
    u32 mode;
    int sop_held = 0;
    if ((unsigned long)sb < 0xffff000000000000UL)
        return -VFS_EIO;
    vfs_memset(&rp, 0, sizeof(rp));
    if (new_path && !g_kern_path(new_path, 0, &rp))
        rinode = vfs_path_inode(&rp);
    if (g_synth_total >= VFS_MAX_SYNTHETIC) {
        if (rinode)
            g_path_put(&rp);
        return -VFS_ENOSPC;
    }
    if (g_str_bytes >= VFS_MAX_STRING_BYTES) {
        if (rinode)
            g_path_put(&rp);
        return -VFS_ENOSPC;
    }
    {
        int rc = vfs_ensure_sop(sb, vfs_sb_pin_inode(parent ? parent->inode : 0));
        if (rc) {
            if (rinode)
                g_path_put(&rp);
            return rc;
        }
        sop_held = 1;
    }
    ino = g_new_inode(sb);
    if (!ino) {
        if (rinode)
            g_path_put(&rp);
        if (sop_held)
            vfs_sop_build_end(sb, 0);
        return -VFS_ENOMEM;
    }
    if (vfs_inode_sb(ino) != sb) {
        /* 布局无法校验时失败关闭，不 iput。 */
        printk("VirtualFileSystem: 合成 i_sb 不一致 ino=%px 实际=%px 期望=%px\n",
               ino, vfs_inode_sb(ino), sb);
        if (rinode)
            g_path_put(&rp);
        if (sop_held)
            vfs_sop_build_end(sb, 0);
        return -VFS_EIO;
    }
    mode = rinode ? vfs_inode_mode(rinode) : (VFS_S_IFREG | 0644);
    vfs_inode_set_mode(ino, mode);
    vfs_inode_set_uid(ino, rinode ? vfs_inode_uid(rinode) : 0);
    vfs_inode_set_gid(ino, rinode ? vfs_inode_gid(rinode) : 0);
    ist = vfs_state_get(ino);
    if (!ist)
        ist = vfs_state_create(ino, 0);
    if (!ist) {
        /* 无 state 时绝不能 iput，否则触发 fs evict。 */
        printk("VirtualFileSystem: 合成 state 分配失败，inode 泄漏\n");
        if (rinode)
            g_path_put(&rp);
        if (sop_held)
            vfs_sop_build_end(sb, 0);
        return -VFS_ENOMEM;
    }
    g_synth_total++;
    ist->synthetic = 1;
    ist->evicted = 0;
    ist->inode_ref = 0;
    ist->active = 1;
    ist->sb = sb;
    if (ist->backing) {
        g_iput((struct inode *)ist->backing);
        ist->backing = 0;
    }
    if (rinode && g_igrab)
        ist->backing = g_igrab((struct inode *)rinode);
    ist->parent_inode = parent ? parent->inode : 0;
    vfs_memset(ist->name, 0, sizeof(ist->name));
    if (name && name_len) {
        unsigned int n = name_len;
        if (n >= sizeof(ist->name))
            n = sizeof(ist->name) - 1;
        vfs_memcpy(ist->name, name, n);
    }
    if (!seed_dir_entries)
        vfs_entry_add(ist, new_path, uid_start, uid_end, deny_start, deny_end);
    /* synthetic inode 共享；子项按 UID 分别播种。 */
    if (seed_dir_entries && parent && name && name_len) {
        struct vfs_entry *pe;
        for (pe = parent->entries; pe; pe = pe->next) {
            char rp[VFS_PATH_MAX];
            u32 us, ue, ds, de;
            unsigned long fl;
            int valid = 0;
            vfs_memset(rp, 0, sizeof(rp));
            fl = vfs_lock_irqsave(&g_rule_lock);
            if (pe->active && pe->new_path) {
                int n = (int)vfs_strlen(pe->new_path);
                if (n > 0 && n + 1 + (int)name_len < (int)sizeof(rp)) {
                    vfs_memcpy(rp, pe->new_path, (size_t)n);
                    rp[n] = '/';
                    vfs_memcpy(rp + n + 1, name, name_len);
                    rp[n + 1 + (int)name_len] = 0;
                    us = pe->uid_start;
                    ue = pe->uid_end;
                    ds = pe->deny_start;
                    de = pe->deny_end;
                    valid = 1;
                }
            }
            vfs_unlock_irqrestore(&g_rule_lock, fl);
            if (valid)
                vfs_entry_add(ist, rp, us, ue, ds, de);
        }
    } else if (parent && name && name_len) {
        struct vfs_child *c;
        for (c = parent->children; c; c = c->next) {
            char rp[VFS_PATH_MAX];
            u32 us, ue, ds, de;
            unsigned long fl;
            int valid = 0;
            vfs_memset(rp, 0, sizeof(rp));
            fl = vfs_lock_irqsave(&g_rule_lock);
            if (c->active && !(c->flags & VFS_FLAG_HIDE) && c->new_path &&
                vfs_name_eq(name, name_len, c->name)) {
                int n = (int)vfs_strlen(c->new_path);
                if (n < (int)sizeof(rp)) {
                    vfs_memcpy(rp, c->new_path, (size_t)n + 1);
                    us = c->uid_start;
                    ue = c->uid_end;
                    ds = c->deny_start;
                    de = c->deny_end;
                    valid = 1;
                }
            }
            vfs_unlock_irqrestore(&g_rule_lock, fl);
            if (valid)
                vfs_entry_add(ist, rp, us, ue, ds, de);
        }
    }
    ist->is_dir = ((mode & VFS_S_IFMT) == VFS_S_IFDIR);
    ist->replace_dir = 0;
    ist->uid_start = uid_start;
    ist->uid_end = uid_end;
    ist->deny_start = deny_start;
    ist->deny_end = deny_end;
    ist->new_path = new_path ? vfs_strdup(new_path) : 0;   /* 旧字符串保留 */
    if (ist->is_dir)
        vfs_install_dir_ops(ist);
    else
        vfs_install_file_ops(ist);
    {
        int secrc = vfs_copy_inode_security(ino, rinode);
        if (secrc) {
            printk("VirtualFileSystem: 合成 security 初始化失败 %d ino=%px\n",
                   secrc, ino);
            if (g_synth_total > 0)
                g_synth_total--;
            ist->active = 0;
            ist->synthetic = 0;
            ist->inode = 0;
            ist->fake_iop = 0;
            ist->fake_fop = 0;
            if (ist->backing) {
                g_iput((struct inode *)ist->backing);
                ist->backing = 0;
            }
            vfs_release_entry_backings(ist);
            if (rinode)
                g_path_put(&rp);
            if (sop_held)
                vfs_sop_build_end(sb, 0);
            return secrc;
        }
    }
    /* new_inode() 不返回 I_NEW，无需 unlock_new_inode()。 */
    g_d_add(dentry, (struct inode *)ino);
    if (rinode)
        g_path_put(&rp);
    if (sop_held)
        vfs_sop_build_end(sb, 1);
    return 0;
}
static struct dentry *vfs_lookup(struct inode *dir, struct dentry *dentry, unsigned int flags)
{
    struct vfs_state *st;
    const char *name;
    unsigned int len;
    u32 uid;
    void *orig_iop;
    (void)flags;
    name = vfs_dentry_name(dentry);
    len = vfs_dentry_namelen(dentry);
    if (!name || !len)
        return 0;
    uid = (u32)current_uid();
    st = vfs_state_get(dir);
    if (g_internal) {
        void *fn = (st && st->orig_iop) ? vfs_slot(st->orig_iop, IOP_LOOKUP) : 0;
        if (fn)
            return ((struct dentry *(*)(struct inode *, struct dentry *, unsigned int))fn)
                (dir, dentry, flags);
        return 0;
    }
    if (!g_active || !vfs_state_ok(st, dir) || !st->active) {
        if (st && st->orig_iop) {
            void *fn = vfs_slot(st->orig_iop, IOP_LOOKUP);
            if (fn)
                return ((struct dentry *(*)(struct inode *, struct dentry *, unsigned int))fn)
                    (dir, dentry, flags);
        }
        return 0;
    }
    {
        struct vfs_child_snap cs;
        if (!vfs_child_copy(st, name, len, uid, &cs)) {
            if (cs.flags & VFS_FLAG_HIDE) {
                /* 返回 ERR_PTR 丢弃 dentry，避免缓存 negative。 */
                return (struct dentry *)(long)(-VFS_ENOENT);
            }
            if (cs.target_inode) {
                struct vfs_state *tst = vfs_state_get(cs.target_inode);
                /* 真实目标已存在：直接走真实查找，避免每次新建合成 inode。 */
                if (tst && tst->active && !tst->synthetic)
                    goto vfs_orig_lookup;
            }
            if (!cs.target_inode) {
                struct dentry *r;
                void *fn = st->orig_iop ? vfs_slot(st->orig_iop, IOP_LOOKUP) : 0;
                r = fn ? ((struct dentry *(*)(struct inode *, struct dentry *, unsigned int))fn)
                         (dir, dentry, flags) : 0;
                if ((unsigned long)r >= (unsigned long)-4095)
                    return r;
                {
                    void *ti = vfs_dentry_inode(r ? r : dentry);
                    char sp[VFS_PATH_MAX];
                    int sn;
                    if (!ti) {
                        vfs_dops_attach(st, r ? r : dentry, name, len);
                        return r;
                    }
                    sn = st->dir_path ? (int)vfs_strlen(st->dir_path) : 0;
                    if (sn <= 0 || sn + 1 + (int)len >= (int)sizeof(sp)) {
                        return r;
                    }
                    vfs_memcpy(sp, st->dir_path, (size_t)sn);
                    sp[sn] = '/';
                    vfs_memcpy(sp + sn + 1, name, len);
                    sp[sn + 1 + (int)len] = 0;
                    if (vfs_activate_pending(st, name, len, &cs, ti, sp))
                        vfs_dops_attach(st, r ? r : dentry, name, len);
                }
                return r;
            }
            {
                void *sb = vfs_lookup_sb(st, dir, dentry);
                int rr;
                if (!sb)
                    return (struct dentry *)(long)(-VFS_EIO);
                /* 先挂 d_op，避免实例化后被其他 UID 以真实视图命中。 */
                vfs_dops_attach(st, dentry, name, len);
                rr = vfs_synthetic_lookup(dentry, sb, cs.new_path,
                                         cs.uid_start, cs.uid_end,
                                         cs.deny_start, cs.deny_end,
                                         st, name, len, 0);
                if (!rr)
                    vfs_dops_attach(st, dentry, name, len);
                return rr ? (struct dentry *)(long)rr : 0;
            }
        }
    }
    /* 无显式子项：替换模式隐藏未知名字，普通目录按后端动态解析。 */
    if (st->is_dir) {
        char dpath[VFS_PATH_MAX];
        if (vfs_entry_copy(st, uid, dpath, sizeof(dpath)) != 0)
            goto vfs_orig_lookup;
        {
            char rpb[VFS_PATH_MAX];
            int n = (int)vfs_strlen(dpath);
            if (n > 0 && n + 1 + (int)len < VFS_PATH_MAX) {
                struct vfs_path bp;
                vfs_memcpy(rpb, dpath, (size_t)n);
                rpb[n] = '/';
                vfs_memcpy(rpb + n + 1, name, len);
                rpb[n + 1 + (int)len] = 0;
                vfs_memset(&bp, 0, sizeof(bp));
                if (!g_kern_path(rpb, 0, &bp)) {
                    {
                    void *bi = vfs_path_inode(&bp);
                    struct vfs_state *bs = bi ? vfs_state_get(bi) : 0;
                    int cyc = bs && bs->active && bs->new_path;
                    g_path_put(&bp);
                    if (cyc)
                        return (struct dentry *)(long)(-VFS_ELOOP);
                    {
                        void *sb = vfs_lookup_sb(st, dir, dentry);
                        int rr;
                        if (!sb)
                            return (struct dentry *)(long)(-VFS_EIO);
                        vfs_dops_attach(st, dentry, name, len);
                        rr = vfs_synthetic_lookup(dentry, sb,
                                                 rpb, uid, uid, 0, 0,
                                                 st, name, len, 1);
                        if (!rr) {
                            vfs_dops_attach(st, dentry, name, len);
                            return 0;
                        }
                    }
                    }
                }
            }
        }
        if (st->replace_dir)
            return (struct dentry *)(long)(-VFS_ENOENT);
    }
vfs_orig_lookup:
    /* 子规则包括 hide：root 建出的正 dentry 也必须挂 d_op，避免 UID 复用。 */
    if (st->is_dir && (vfs_state_has_entry(st) ||
                       vfs_child_any(st, name, len)))
        vfs_dops_attach(st, dentry, name, len);
    orig_iop = st->orig_iop;
    if (orig_iop) {
        void *fn = vfs_slot(orig_iop, IOP_LOOKUP);
        if (fn) {
            struct dentry *r =
                ((struct dentry *(*)(struct inode *, struct dentry *, unsigned int))fn)
                (dir, dentry, flags);
            if (!r && st->is_dir && vfs_state_has_entry(st) &&
                !*(void **)((char *)dentry + D_INODE)) {
                /* 负 dentry 也挂 d_op，供其他 UID 重查；挂不上则丢弃。 */
                if (vfs_dops_attach(st, dentry, name, len))
                    return 0;
                return (struct dentry *)(long)(-VFS_ENOENT);
            }
            if (!r || (unsigned long)r < (unsigned long)-4095)
                vfs_dops_attach(st, r ? r : dentry, name, len);
            return r;
        }
    }
    return 0;
}
static int vfs_getattr(const void *path, void *stat, u32 mask, unsigned int qflags)
{
    void *inode;
    struct vfs_state *st;
    struct vfs_path rp;
    char new_path[VFS_PATH_MAX];
    int err;
    u32 uid;
    g_getattr_calls++;
    uid = (u32)current_uid();
    if (!g_active)
        return -VFS_EIO;
    inode = vfs_path_inode(path);
    if (!inode)
        return -VFS_EIO;
    st = vfs_state_get(inode);
    if (!vfs_state_ok(st, inode) || !st->active)
        return -VFS_EIO;
    if (vfs_entry_copy(st, uid, new_path, sizeof(new_path)) != 0) {
        void *fn = vfs_slot(st->orig_iop, (int)g_iop_getattr);
        if (fn)
            return ((int (*)(const void *, void *, u32, unsigned int))fn)(path, stat, mask, qflags);
        if (g_generic_fillattr)
            g_generic_fillattr(inode, stat);
        return 0;
    }
    vfs_memset(&rp, 0, sizeof(rp));
    err = g_kern_path(new_path, 0, &rp);
    if (err)
        return err;
    if (vfs_path_inode(&rp) == inode) {
        void *fn;
        g_path_put(&rp);
        fn = vfs_slot(st->orig_iop, (int)g_iop_getattr);
        if (fn)
            return ((int (*)(const void *, void *, u32, unsigned int))fn)(path, stat, mask, qflags);
        if (g_generic_fillattr)
            g_generic_fillattr(inode, stat);
        return 0;
    }
    if ((++g_gat_depth) > VFS_RECURSE_MAX) {
        void *fn;
        g_gat_depth--;
        g_path_put(&rp);
        fn = vfs_slot(st->orig_iop, (int)g_iop_getattr);
        if (fn)
            return ((int (*)(const void *, void *, u32, unsigned int))fn)(path, stat, mask, qflags);
        if (g_generic_fillattr)
            g_generic_fillattr(inode, stat);
        return 0;
    }
    err = g_vfs_getattr(&rp, stat, mask, qflags);
    g_gat_depth--;
    g_path_put(&rp);
    return err;
}
static int vfs_open(struct inode *inode, struct file *file)
{
    struct vfs_state *st;
    struct file *rf;
    char new_path[VFS_PATH_MAX];
    int flags;
    u32 uid;
    if (!g_active || g_unloading)
        return -VFS_EIO;
    uid = (u32)current_uid();
    st = vfs_state_get(inode);
    if (st && vfs_state_ok(st, inode) && st->active && st->is_dir) {
        void *fn = st->orig_fop ? vfs_slot(st->orig_fop, FOP_OPEN) : 0;
        int ret = 0;
        if (fn)
            ret = ((int (*)(struct inode *, struct file *))fn)(inode, file);
        if (!ret)
            ret = vfs_open_set(file, 0, st->orig_fop, 0, inode);
        return ret;
    }
    if (st && st->passthru) {
        if (st && st->orig_fop) {
            void *fn = vfs_slot(st->orig_fop, FOP_OPEN);
            if (fn)
                return ((int (*)(struct inode *, struct file *))fn)(inode, file);
        }
        return 0;
    }
    {
    int have = (vfs_entry_copy(st, uid, new_path, sizeof(new_path)) == 0);
    if (!vfs_state_ok(st, inode) || !st->active || !have) {
        if (vfs_state_ok(st, inode) && st->active && !have) {
            if (st->synthetic || !st->dir_path || !st->orig_fop)
                return -VFS_ENOENT;
            flags = (int)(*(u32 *)((char *)file + F_FLAGS));
            if (flags < 0 || flags > 0x00ffffff)
                flags = VFS_O_RDONLY;
            flags &= ~(VFS_O_CREAT | VFS_O_EXCL | VFS_O_NOCTTY);
            st->passthru++;
            rf = g_filp_open(st->dir_path, flags ? flags : VFS_O_RDONLY, 0);
            st->passthru--;
            if (!rf || (unsigned long)rf >= (unsigned long)-4095)
                return -VFS_ENOENT;
            /* 使用原 ops，绕过重定向。 */
            *(void **)((char *)rf + F_OP) = st->orig_fop;
            vfs_open_set(file, rf, st->orig_fop, st->synthetic, inode);
            return 0;
        }
        if (st && st->orig_fop) {
            void *fn = vfs_slot(st->orig_fop, FOP_OPEN);
            if (fn)
                return ((int (*)(struct inode *, struct file *))fn)(inode, file);
        }
        return 0;
    }
    }
    if (!new_path[0])
        return -VFS_ENOENT;
    {
        struct vfs_path bp;
        vfs_memset(&bp, 0, sizeof(bp));
        if (!g_kern_path(new_path, 0, &bp)) {
            void *bi = vfs_path_inode(&bp);
            g_path_put(&bp);
            if (bi == inode) {
                void *fn = vfs_slot(st->orig_fop, FOP_OPEN);
                if (fn)
                    return ((int (*)(struct inode *, struct file *))fn)(inode, file);
                return 0;
            }
        }
    }
    flags = (int)(*(u32 *)((char *)file + F_FLAGS));
    if (flags < 0 || flags > 0x00ffffff)
        flags = VFS_O_RDONLY;
    flags &= ~(VFS_O_CREAT | VFS_O_EXCL | VFS_O_NOCTTY);
    if ((++g_open_depth) > VFS_RECURSE_MAX) {
        g_open_depth--;
        return -VFS_ELOOP;
    }
    rf = g_filp_open(new_path, flags ? flags : VFS_O_RDONLY, 0);
    g_open_depth--;
    if (!rf || (unsigned long)rf >= (unsigned long)-4095)
        return -VFS_ENOENT;
    vfs_open_set(file, rf, st->orig_fop, st->synthetic, inode);
    return 0;
}
static int vfs_release(struct inode *inode, struct file *file)
{
    (void)inode;
    vfs_open_del(file);
    return 0;
}
static long vfs_read(struct file *file, char __user *buf, size_t count, long *ppos)
{
    struct vfs_open *o;
    if (!g_active)
        return -VFS_EIO;
    o = vfs_open_get(file);
    if (!o) {
        struct vfs_state *st = vfs_state_get(*(void **)((char *)file + F_INODE));
        void *fn = st ? vfs_slot(st->orig_fop, FOP_READ) : 0;
        if (fn)
            return ((long (*)(struct file *, char __user *, size_t, long *))fn)
                (file, buf, count, ppos);
        return -VFS_EIO;
    }
    {
        struct file *rf = (struct file *)o->rfile;
        long ret = g_vfs_read(rf, buf, count, ppos);
        vfs_open_put(o);
        return ret;
    }
}
static long vfs_write(struct file *file, const char __user *buf, size_t count, long *ppos)
{
    struct vfs_open *o;
    if (!g_active)
        return -VFS_EIO;
    o = vfs_open_get(file);
    if (!o) {
        struct vfs_state *st = vfs_state_get(*(void **)((char *)file + F_INODE));
        void *fn = st ? vfs_slot(st->orig_fop, FOP_WRITE) : 0;
        if (fn)
            return ((long (*)(struct file *, const char __user *, size_t, long *))fn)
                (file, buf, count, ppos);
        return -VFS_EIO;
    }
    {
        struct file *rf = (struct file *)o->rfile;
        long ret = g_vfs_write(rf, buf, count, ppos);
        vfs_open_put(o);
        return ret;
    }
}
static long vfs_file_pos_get(struct file *file)
{
    if (!file || !g_off_fpos)
        return -1;
    return *(long *)((char *)file + g_off_fpos);
}
static void vfs_file_pos_set(struct file *file, long pos)
{
    if (file && g_off_fpos)
        *(long *)((char *)file + g_off_fpos) = pos;
}
static long vfs_llseek(struct file *file, long off, int whence)
{
    struct vfs_open *o;
    struct vfs_state *st;
    struct file *rf;
    void *orig_llseek;
    long pos;
    if (!g_active)
        return -VFS_EIO;
    st = vfs_state_get(*(void **)((char *)file + F_INODE));
    orig_llseek = st ? vfs_slot(st->orig_fop, FOP_LLSEEK) : 0;
    o = vfs_open_get(file);
    if (!o) {
        if (orig_llseek)
            return ((long (*)(struct file *, long, int))(void *)orig_llseek)
                (file, off, whence);
        return -VFS_ESPIPE;
    }
    rf = (struct file *)o->rfile;
    if (!rf) {
        vfs_open_put(o);
        return -VFS_EINVAL;
    }
    if (whence == VFS_SEEK_SET) {
        pos = off;
    } else if (whence == VFS_SEEK_CUR) {
        long cur = vfs_file_pos_get(file);
        if (cur < 0 && orig_llseek)
            cur = ((long (*)(struct file *, long, int))(void *)orig_llseek)
                (file, 0, VFS_SEEK_CUR);
        if (cur < 0)
            cur = 0;
        pos = cur + off;
    } else if (whence == VFS_SEEK_END) {
        pos = g_vfs_llseek(rf, off, VFS_SEEK_END);
    } else {
        pos = g_vfs_llseek(rf, off, whence);
    }
    if (pos >= 0) {
        g_vfs_llseek(rf, pos, VFS_SEEK_SET);
        if (g_off_fpos)
            vfs_file_pos_set(file, pos);
        else if (orig_llseek)
            ((long (*)(struct file *, long, int))(void *)orig_llseek)
                (file, pos, VFS_SEEK_SET);
    }
    vfs_open_put(o);
    return pos;
}
static void *vfs_orig_slot(struct file *file, int slot)
{
    struct vfs_state *st = vfs_state_get(*(void **)((char *)file + F_INODE));
    return st ? vfs_slot(st->orig_fop, slot) : 0;
}
static long vfs_read_iter(void *iocb, void *iter)
{
    struct file *file = *(struct file **)((char *)iocb + KIOCB_FILP);
    struct vfs_open *o;
    void *fn;
    long ret;
    if (vfs_gate_enter())
        return -VFS_EIO;
    if (!g_active) {
        vfs_gate_leave();
        return -VFS_EIO;
    }
    if (*(void **)((char *)iocb + KIOCB_COMPLETE)) {
        /* 异步完成期间不能安全替换 ki_filp */
        vfs_gate_leave();
        return -VFS_EOPNOTSUPP;
    }
    o = vfs_open_get(file);
    if (!o) {
        fn = vfs_orig_slot(file, FOP_READ_ITER);
        ret = fn ? ((long (*)(void *, void *))fn)(iocb, iter) : -VFS_EINVAL;
        vfs_gate_leave();
        return ret;
    }
    fn = o->rfile ? vfs_slot(*(void **)((char *)o->rfile + F_OP), FOP_READ_ITER) : 0;
    if (fn) {
        void *saved = *(void **)((char *)iocb + KIOCB_FILP);
        *(void **)((char *)iocb + KIOCB_FILP) = o->rfile;
        ret = ((long (*)(void *, void *))fn)(iocb, iter);
        *(void **)((char *)iocb + KIOCB_FILP) = saved;
    } else {
        ret = -VFS_EINVAL;
    }
    vfs_open_put(o);
    vfs_gate_leave();
    return ret;
}
static long vfs_write_iter(void *iocb, void *iter)
{
    struct file *file = *(struct file **)((char *)iocb + KIOCB_FILP);
    struct vfs_open *o;
    void *fn;
    long ret;
    if (vfs_gate_enter())
        return -VFS_EIO;
    if (!g_active) {
        vfs_gate_leave();
        return -VFS_EIO;
    }
    if (*(void **)((char *)iocb + KIOCB_COMPLETE)) {
        vfs_gate_leave();
        return -VFS_EOPNOTSUPP;
    }
    o = vfs_open_get(file);
    if (!o) {
        fn = vfs_orig_slot(file, FOP_WRITE_ITER);
        ret = fn ? ((long (*)(void *, void *))fn)(iocb, iter) : -VFS_EINVAL;
        vfs_gate_leave();
        return ret;
    }
    fn = o->rfile ? vfs_slot(*(void **)((char *)o->rfile + F_OP), FOP_WRITE_ITER) : 0;
    if (fn) {
        void *saved = *(void **)((char *)iocb + KIOCB_FILP);
        *(void **)((char *)iocb + KIOCB_FILP) = o->rfile;
        ret = ((long (*)(void *, void *))fn)(iocb, iter);
        *(void **)((char *)iocb + KIOCB_FILP) = saved;
    } else {
        ret = -VFS_EINVAL;
    }
    vfs_open_put(o);
    vfs_gate_leave();
    return ret;
}
static long vfs_forward_file(struct file *file, int slot, int nargs, long a1, long a2, long a3)
{
    struct vfs_open *o;
    void *fn;
    long ret;
    (void)nargs;
    o = vfs_open_get(file);
    if (o) {
        fn = o->rfile ? vfs_slot(*(void **)((char *)o->rfile + F_OP), slot) : 0;
        if (fn && slot == FOP_FSYNC)
            ret = ((long (*)(struct file *, long, long, int))(void *)fn)
                ((struct file *)o->rfile, a1, a2, (int)a3);
        else if (fn)
            ret = ((long (*)(struct file *, long, long))fn)((struct file *)o->rfile, a1, a2);
        else
            ret = -VFS_EINVAL;
        vfs_open_put(o);
        return ret;
    }
    fn = vfs_orig_slot(file, slot);
    if (!fn)
        return -VFS_EINVAL;
    if (slot == FOP_FSYNC)
        return ((long (*)(struct file *, long, long, int))(void *)fn)(file, a1, a2, (int)a3);
    return ((long (*)(struct file *, long, long))fn)(file, a1, a2);
}
static int vfs_fsync(struct file *file, long start, long end, int datasync)
{
    long ret;
    if (vfs_gate_enter())
        return -VFS_EIO;
    ret = vfs_forward_file(file, FOP_FSYNC, 1, start, end, datasync);
    vfs_gate_leave();
    return (int)ret;
}
static long vfs_ioctl_common(struct file *file, unsigned int cmd, unsigned long arg, int slot)
{
    struct vfs_open *o;
    void *fn;
    long ret;
    if (vfs_gate_enter())
        return -VFS_EIO;
    o = vfs_open_get(file);
    fn = o ? (o->rfile ? vfs_slot(*(void **)((char *)o->rfile + F_OP), slot) : 0)
           : vfs_orig_slot(file, slot);
    if (!fn)
        ret = -VFS_ENOTTY;
    else if (o)
        ret = ((long (*)(struct file *, unsigned int, unsigned long))(void *)fn)
            ((struct file *)o->rfile, cmd, arg);
    else
        ret = ((long (*)(struct file *, unsigned int, unsigned long))(void *)fn)(file, cmd, arg);
    if (o)
        vfs_open_put(o);
    vfs_gate_leave();
    return ret;
}
static long vfs_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
    return vfs_ioctl_common(file, cmd, arg, FOP_IOCTL);
}
static long vfs_compat_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
    return vfs_ioctl_common(file, cmd, arg, FOP_COMPAT_IOCTL);
}
static long vfs_splice_read(struct file *file, long *ppos, void *pipe, size_t len, unsigned int flags)
{
    struct vfs_open *o;
    void *fn;
    long ret;
    if (vfs_gate_enter())
        return -VFS_EIO;
    o = vfs_open_get(file);
    fn = o ? (o->rfile ? vfs_slot(*(void **)((char *)o->rfile + F_OP), FOP_SPLICE_READ) : 0)
           : vfs_orig_slot(file, FOP_SPLICE_READ);
    if (!fn)
        ret = -VFS_EINVAL;
    else if (o) {
        if (!ppos)
            vfs_sync_backing_pos(file, (struct file *)o->rfile);
        ret = ((long (*)(struct file *, long *, void *, size_t, unsigned int))(void *)fn)
            ((struct file *)o->rfile, ppos, pipe, len, flags);
    }
    else
        ret = ((long (*)(struct file *, long *, void *, size_t, unsigned int))(void *)fn)
            (file, ppos, pipe, len, flags);
    if (o)
        vfs_open_put(o);
    vfs_gate_leave();
    return ret;
}
static long vfs_splice_write(void *pipe, struct file *file, long *ppos, size_t len, unsigned int flags)
{
    struct vfs_open *o;
    void *fn;
    long ret;
    if (vfs_gate_enter())
        return -VFS_EIO;
    o = vfs_open_get(file);
    fn = o ? (o->rfile ? vfs_slot(*(void **)((char *)o->rfile + F_OP), FOP_SPLICE_WRITE) : 0)
           : vfs_orig_slot(file, FOP_SPLICE_WRITE);
    if (!fn)
        ret = -VFS_EINVAL;
    else if (o)
        ret = ((long (*)(void *, struct file *, long *, size_t, unsigned int))(void *)fn)
            (pipe, (struct file *)o->rfile, ppos, len, flags);
    else
        ret = ((long (*)(void *, struct file *, long *, size_t, unsigned int))(void *)fn)
            (pipe, file, ppos, len, flags);
    if (o)
        vfs_open_put(o);
    vfs_gate_leave();
    return ret;
}
static long vfs_fallocate(struct file *file, int mode, long off, long len)
{
    struct vfs_open *o;
    void *fn;
    long ret;
    if (vfs_gate_enter())
        return -VFS_EIO;
    o = vfs_open_get(file);
    fn = o ? (o->rfile ? vfs_slot(*(void **)((char *)o->rfile + F_OP), FOP_FALLOCATE) : 0)
           : vfs_orig_slot(file, FOP_FALLOCATE);
    if (!fn)
        ret = -VFS_EOPNOTSUPP;
    else if (o)
        ret = ((long (*)(struct file *, int, long, long))(void *)fn)
            ((struct file *)o->rfile, mode, off, len);
    else
        ret = ((long (*)(struct file *, int, long, long))(void *)fn)(file, mode, off, len);
    if (o)
        vfs_open_put(o);
    vfs_gate_leave();
    return ret;
}
static long vfs_copy_file_range(struct file *in, long in_off, struct file *out,
                               long out_off, size_t len, unsigned int flags)
{
    struct vfs_open *oi, *oo;
    struct file *ri = in, *ro = out;
    long ret;
    if (vfs_gate_enter())
        return -VFS_EIO;
    oi = vfs_open_get(in);
    oo = vfs_open_get(out);
    if (oi && oi->rfile)
        ri = (struct file *)oi->rfile;
    if (oo && oo->rfile)
        ro = (struct file *)oo->rfile;
    ret = g_vfs_copy_file_range
        ? g_vfs_copy_file_range(ri, in_off, ro, out_off, len, flags)
        : -VFS_EINVAL;
    if (oi)
        vfs_open_put(oi);
    if (oo)
        vfs_open_put(oo);
    vfs_gate_leave();
    return ret;
}
static unsigned int vfs_poll(struct file *file, void *wait)
{
    struct vfs_open *o;
    void *fn;
    unsigned int ret;
    if (vfs_gate_enter())
        return 0;
    o = vfs_open_get(file);
    fn = o ? (o->rfile ? vfs_slot(*(void **)((char *)o->rfile + F_OP), FOP_POLL) : 0)
           : vfs_orig_slot(file, FOP_POLL);
    if (!fn)
        ret = VFS_DEFAULT_POLLMASK;
    else if (o)
        ret = ((unsigned int (*)(struct file *, void *))(void *)fn)((struct file *)o->rfile, wait);
    else
        ret = ((unsigned int (*)(struct file *, void *))(void *)fn)(file, wait);
    if (o)
        vfs_open_put(o);
    vfs_gate_leave();
    return ret;
}
static int vfs_flush(struct file *file, void *id)
{
    struct vfs_open *o;
    void *fn;
    int ret;
    if (vfs_gate_enter())
        return 0;
    o = vfs_open_get(file);
    fn = o ? (o->rfile ? vfs_slot(*(void **)((char *)o->rfile + F_OP), FOP_FLUSH) : 0)
           : vfs_orig_slot(file, FOP_FLUSH);
    if (!fn)
        ret = 0;
    else if (o)
        ret = ((int (*)(struct file *, void *))(void *)fn)((struct file *)o->rfile, id);
    else
        ret = ((int (*)(struct file *, void *))(void *)fn)(file, id);
    if (o)
        vfs_open_put(o);
    vfs_gate_leave();
    return ret;
}
static long vfs_fadvise(struct file *file, long start, long len, int advice)
{
    struct vfs_open *o;
    void *fn;
    long ret;
    if (vfs_gate_enter())
        return -VFS_EIO;
    o = vfs_open_get(file);
    if (o && o->rfile && g_vfs_fadvise) {
        ret = g_vfs_fadvise((struct file *)o->rfile, start, len, advice);
    } else {
        fn = (o && o->rfile) ? vfs_slot(*(void **)((char *)o->rfile + F_OP), FOP_FADVISE)
             : (o ? 0 : vfs_orig_slot(file, FOP_FADVISE));
        if (!fn)
            ret = -VFS_EINVAL;
        else if (o)
            ret = ((long (*)(struct file *, long, long, int))(void *)fn)
                ((struct file *)o->rfile, start, len, advice);
        else
            ret = ((long (*)(struct file *, long, long, int))(void *)fn)(file, start, len, advice);
    }
    if (o)
        vfs_open_put(o);
    vfs_gate_leave();
    return ret;
}
static long vfs_sendpage(struct file *file, void *page, int offset, size_t size,
                        long *ppos, int more)
{
    struct vfs_open *o;
    void *fn;
    long ret;
    if (vfs_gate_enter())
        return -VFS_EIO;
    o = vfs_open_get(file);
    fn = o ? (o->rfile ? vfs_slot(*(void **)((char *)o->rfile + F_OP), FOP_SENDPAGE) : 0)
           : vfs_orig_slot(file, FOP_SENDPAGE);
    if (!fn)
        ret = -VFS_EINVAL;
    else if (o) {
        if (!ppos)
            vfs_sync_backing_pos(file, (struct file *)o->rfile);
        ret = ((long (*)(struct file *, void *, int, size_t, long *, int))(void *)fn)
            ((struct file *)o->rfile, page, offset, size, ppos, more);
    }
    else
        ret = ((long (*)(struct file *, void *, int, size_t, long *, int))(void *)fn)
            (file, page, offset, size, ppos, more);
    if (o)
        vfs_open_put(o);
    vfs_gate_leave();
    return ret;
}
static int vfs_mmap(struct file *file, void *vma)
{
    struct vfs_open *o;
    struct vfs_state *st;
    struct file *mf;
    int off, ret;
    unsigned int flags;
    if (!g_active)
        return -VFS_EIO;
    o = vfs_open_get(file);
    if (!o)
        return -VFS_EIO;
    vfs_open_put(o);
    st = vfs_state_get(*(void **)((char *)file + F_INODE));
    if (!st || st->magic != VFS_STATE_MAGIC)
        return -VFS_EIO;
    {
        char new_path[VFS_PATH_MAX];
        if (vfs_entry_copy(st, (u32)current_uid(), new_path, sizeof(new_path)) != 0)
            return -VFS_EIO;
        flags = (*(u32 *)((char *)file + F_FLAGS)) & ~(u32)(VFS_O_CREAT | VFS_O_EXCL | VFS_O_NOCTTY);
        mf = g_filp_open(new_path, flags ? (int)flags : VFS_O_RDONLY, 0);
    }
    if (!mf || (unsigned long)mf >= (unsigned long)-4095)
        return -VFS_ENOENT;
    /* 扫描 vma 找唯一原 file 指针，避免误命中 vm_private_data。 */
    {
        int hits = 0;
        off = -1;
        for (int q = 0; q + (int)sizeof(void *) <= 512; q += sizeof(void *)) {
            if (*(void **)((char *)vma + q) == (void *)file) {
                hits++;
                off = q;
            }
        }
        if (hits != 1) {
            g_fput(mf);
            return -VFS_EIO;
        }
    }
    *(void **)((char *)vma + off) = mf;
    {
        void *fop = *(void **)((char *)mf + F_OP);
        void *mfn = vfs_slot(fop, FOP_MMAP);
        if (!mfn) {
            *(void **)((char *)vma + off) = file;
            g_fput(mf);
            return -VFS_ENODEV;
        }
        ret = ((int (*)(struct file *, void *))mfn)(mf, vma);
    }
    if (ret) {
        *(void **)((char *)vma + off) = file;
        g_fput(mf);
    } else {
        /* VMA 持有原 file 引用；替换后释放，避免 open 表泄漏。 */
        g_fput((struct file *)file);
    }
    return ret;
}
/* dir_context：4.19 actor 返回 int */
struct vfs_dctx {
    int (*actor)(struct vfs_dctx *, const char *, int, loff_t, u64, unsigned int);
    long long pos;
};
struct vfs_proxy {
    struct vfs_dctx ctx;
    void *orig;
    struct vfs_state *st;
    int emitted;
};
static int vfs_dctx_emit(struct vfs_dctx *ctx, const char *name, int len, u64 ino, unsigned int type)
{
    if (!ctx->actor)
        return -1;
    return ctx->actor(ctx, name, len, ctx->pos, ino, type);
}
static int vfs_proxy_actor(struct vfs_dctx *ctx, const char *name, int namelen, loff_t offset,
                          u64 ino, unsigned int d_type)
{
    struct vfs_proxy *p = (struct vfs_proxy *)((char *)ctx - __builtin_offsetof(struct vfs_proxy, ctx));
    struct vfs_dctx *orig = (struct vfs_dctx *)p->orig;
    u32 uid = (u32)current_uid();
    int ret;
    if (namelen > 0 && !(namelen <= 2 && name[0] == '.' && (namelen == 1 || name[1] == '.'))) {
        struct vfs_child_snap cs;
        if (!vfs_child_copy(p->st, name, (unsigned int)namelen, uid, &cs)) {
            orig->pos = offset;
            return 0;
        }
    }
    ((struct vfs_dctx *)orig)->pos = offset;
    ret = orig->actor(orig, name, namelen, offset, ino, d_type);
    ctx->pos = orig->pos;
    p->emitted = 1;
    return ret;
}
static int vfs_backing_actor(struct vfs_dctx *ctx, const char *name, int namelen, loff_t offset,
                            u64 ino, unsigned int d_type)
{
    struct vfs_proxy *p = (struct vfs_proxy *)((char *)ctx - __builtin_offsetof(struct vfs_proxy, ctx));
    struct vfs_dctx *orig = (struct vfs_dctx *)p->orig;
    u32 uid = (u32)current_uid();
    int ret;
    if (namelen <= 2 && name[0] == '.' && (namelen == 1 || name[1] == '.')) {
        orig->pos = offset;
        return 0; /* "." ".." 由原目录阶段提供 */
    }
    if (namelen > 0) {
        struct vfs_child_snap cs;
        if (!vfs_child_copy(p->st, name, (unsigned int)namelen, uid, &cs)) {
            orig->pos = offset;
            return 0; /* 显式规则覆盖 → 由虚拟阶段处理 */
        }
    }
    ((struct vfs_dctx *)orig)->pos = offset;
    ret = orig->actor(orig, name, namelen, offset, ino, d_type);
    ctx->pos = orig->pos;
    p->emitted = 1;
    return ret;
}
/* merge 目录的原目录条目：过滤显式规则覆盖的名字与 backing 已有同名 */
static int vfs_merge_orig_actor(struct vfs_dctx *ctx, const char *name, int namelen, loff_t offset,
                               u64 ino, unsigned int d_type)
{
    struct vfs_proxy *p = (struct vfs_proxy *)((char *)ctx - __builtin_offsetof(struct vfs_proxy, ctx));
    struct vfs_dctx *orig = (struct vfs_dctx *)p->orig;
    u32 uid = (u32)current_uid();
    int ret;
    if (namelen > 0 && !(namelen <= 2 && name[0] == '.' && (namelen == 1 || name[1] == '.'))) {
        struct vfs_child_snap cs;
        if (!vfs_child_copy(p->st, name, (unsigned int)namelen, uid, &cs)) {
            orig->pos = offset;
            return 0; /* 显式规则 → 由虚拟阶段处理 */
        }
        /* backing 已有同名 → 阶段 1 已列出，过滤避免重复 */
        {
            char dpath[VFS_PATH_MAX];
            char rpb[VFS_PATH_MAX];
            int n;
            if (vfs_entry_copy(p->st, uid, dpath, sizeof(dpath)) == 0 &&
                (n = (int)vfs_strlen(dpath)) > 0 &&
                n + 1 + namelen < VFS_PATH_MAX) {
                struct vfs_path bp;
                vfs_memcpy(rpb, dpath, (size_t)n);
                rpb[n] = '/';
                vfs_memcpy(rpb + n + 1, name, (size_t)namelen);
                rpb[n + 1 + namelen] = 0;
                vfs_memset(&bp, 0, sizeof(bp));
                if (!g_kern_path(rpb, 0, &bp)) {
                    g_path_put(&bp);
                    orig->pos = offset;
                    return 0; /* backing 已有同名，跳过 */
                }
            }
        }
    }
    ((struct vfs_dctx *)orig)->pos = offset;
    ret = orig->actor(orig, name, namelen, offset, ino, d_type);
    ctx->pos = orig->pos;
    p->emitted = 1;
    return ret;
}
static int vfs_call_iterate(void *rfile, void *ctx)
{
    void *fop = *(void **)((char *)rfile + F_OP);
    void *fn = vfs_slot(fop, FOP_ITERATE_SHARED);
    if (!fn)
        fn = vfs_slot(fop, FOP_ITERATE);
    if (!fn)
        return -VFS_ENOTDIR;
    return ((int (*)(struct file *, void *))fn)((struct file *)rfile, ctx);
}
static int vfs_iterate(struct file *file, void *ctx)
{
    struct vfs_state *st;
    struct vfs_dctx *dc = (struct vfs_dctx *)ctx;
    struct vfs_entry *se;
    void *df;
    u32 uid;
    if (!g_active)
        return -VFS_EIO;
    uid = (u32)current_uid();
    st = vfs_state_get(*(void **)((char *)file + F_INODE));
    if (!vfs_state_ok(st, *(void **)((char *)file + F_INODE)))
        return -VFS_ENOTDIR;
    if (!st->active)
        return vfs_orig_iterate(file, ctx, st);
    /* 目录规则：replace 只列 backing；merge 列 backing + 原目录独有条目。 */
    if (st->new_dir_file) {
        se = vfs_entry_select(st, uid);
        if (!se)
            return vfs_orig_iterate(file, ctx, st);
        /* 多 UID 规则下 new_dir_file 只是最后一条；优先用当前 UID 的 backing。 */
        df = se->bfile ? se->bfile : st->new_dir_file;
        if (!st->replace_dir) {
            struct vfs_proxy proxy;
            int res;
            u64 p2;
            /* 虚拟子项阶段 */
            if (VFS_POS_IS_MAGIC(dc->pos))
                goto emit_virtual;
            /* 阶段 2：原目录条目（过滤显式规则与 backing 同名） */
            if (VFS_POS_IS_MAGIC2(dc->pos)) {
                p2 = (u64)dc->pos & 0xffffffffffffULL;
                vfs_memset(&proxy, 0, sizeof(proxy));
                proxy.ctx.actor = vfs_merge_orig_actor;
                proxy.ctx.pos = (long long)p2;
                proxy.orig = ctx;
                proxy.st = st;
                res = vfs_orig_iterate(file, &proxy.ctx, st);
                dc->pos = (long long)(((u64)VFS_POS_MAGIC2 << 48) | (u64)proxy.ctx.pos);
                if (res < 0 || proxy.emitted)
                    return res;
                dc->pos = (long long)((u64)VFS_POS_MAGIC << 48);
                goto emit_virtual;
            }
            /* 阶段 1：backing 条目（跳过 "." ".." 与显式规则名） */
            vfs_memset(&proxy, 0, sizeof(proxy));
            proxy.ctx.actor = vfs_backing_actor;
            proxy.ctx.pos = dc->pos;
            proxy.orig = ctx;
            proxy.st = st;
            if ((++g_iter_depth) > VFS_RECURSE_MAX) {
                g_iter_depth--;
                return 0;
            }
            res = vfs_call_iterate(df, &proxy.ctx);
            g_iter_depth--;
            dc->pos = proxy.ctx.pos;
            if (res < 0 || proxy.emitted)
                return res;
            /* 阶段 1 完成 → 同一调用内进入阶段 2 */
            vfs_memset(&proxy, 0, sizeof(proxy));
            proxy.ctx.actor = vfs_merge_orig_actor;
            proxy.ctx.pos = 0;
            proxy.orig = ctx;
            proxy.st = st;
            res = vfs_orig_iterate(file, &proxy.ctx, st);
            dc->pos = (long long)(((u64)VFS_POS_MAGIC2 << 48) | (u64)proxy.ctx.pos);
            if (res < 0 || proxy.emitted)
                return res;
            dc->pos = (long long)((u64)VFS_POS_MAGIC << 48);
            goto emit_virtual;
        }
        {
            int r;
            if ((++g_iter_depth) > VFS_RECURSE_MAX) {
                g_iter_depth--;
                return 0;
            }
            r = vfs_call_iterate(df, ctx);
            g_iter_depth--;
            return r;
        }
    }
    /* 继续虚拟子项 */
    if (VFS_POS_IS_MAGIC(dc->pos)) {
        u32 idx = (u32)dc->pos;
        if (idx & VFS_POS_DONE)
            return 0;
        goto emit_virtual;
    }
    /* 阶段 1：原目录项，按 hide/注入过滤 */
    {
        struct vfs_proxy proxy;
        int res;
        vfs_memset(&proxy, 0, sizeof(proxy));
        proxy.ctx.actor = vfs_proxy_actor;
        proxy.ctx.pos = dc->pos;
        proxy.orig = ctx;
        proxy.st = st;
        res = vfs_orig_iterate(file, &proxy.ctx, st);
        dc->pos = proxy.ctx.pos;
        if (res < 0 || proxy.emitted)
            return res;
    }
    dc->pos = (long long)((u64)VFS_POS_MAGIC << 48);
emit_virtual:
    {
        u32 idx = (u32)dc->pos;
        u32 seen = 0, total = 0, i;
        struct vfs_iter_item { char name[VFS_NAME_MAX]; };
        struct vfs_iter_item *items = 0;
        unsigned long fl;
        struct vfs_child *c;
        fl = vfs_lock_irqsave(&g_rule_lock);
        for (c = st->children; c; c = c->next) {
            if (!c->active || (c->flags & VFS_FLAG_HIDE))
                continue;
            if (!vfs_uid_match(c->uid_start, c->uid_end, c->deny_start, c->deny_end, uid))
                continue;
            if (vfs_child_select_locked(st, c->name, (unsigned int)vfs_strlen(c->name), uid) != c)
                continue;
            if (total < VFS_ITER_MAX)
                total++;
        }
        vfs_unlock_irqrestore(&g_rule_lock, fl);
        if (total) {
            items = g_kmalloc(total * sizeof(*items), VFS_GFP_KERNEL);
            if (items) {
                u32 n = 0;
                fl = vfs_lock_irqsave(&g_rule_lock);
                for (c = st->children; c && n < total; c = c->next) {
                    int ln;
                    if (!c->active || (c->flags & VFS_FLAG_HIDE))
                        continue;
                    if (!vfs_uid_match(c->uid_start, c->uid_end, c->deny_start, c->deny_end, uid))
                        continue;
                    if (vfs_child_select_locked(st, c->name, (unsigned int)vfs_strlen(c->name), uid) != c)
                        continue;
                    ln = (int)vfs_strlen(c->name);
                    if (ln >= VFS_NAME_MAX)
                        ln = VFS_NAME_MAX - 1;
                    vfs_memcpy(items[n].name, c->name, (size_t)ln);
                    items[n].name[ln] = 0;
                    n++;
                }
                vfs_unlock_irqrestore(&g_rule_lock, fl);
                total = n;
            } else {
                total = 0;
            }
        }
        for (i = 0; i < total; i++) {
            u64 pos;
            if (seen++ < idx)
                continue;
            pos = ((u64)VFS_POS_MAGIC << 48) | idx;
            dc->pos = (long long)pos;
            if (vfs_dctx_emit(dc, items[i].name, (int)vfs_strlen(items[i].name), 0, VFS_S_IFREG) != 0) {
                dc->pos = (long long)pos; /* 重试当前项 */
                g_kfree(items);
                return 0;
            }
            dc->pos = (long long)(pos + 1);
            idx++;
        }
        if (items)
            g_kfree(items);
        dc->pos = (long long)(((u64)VFS_POS_MAGIC << 48) | VFS_POS_DONE);
        return 0;
    }
}
/* 用保存的 state 调原 iterate，避免递归进入 fake fops。 */
static int vfs_orig_iterate(struct file *file, void *ctx, struct vfs_state *st)
{
    void *fop = st ? st->orig_fop : 0;
    void *fn = vfs_slot(fop, FOP_ITERATE_SHARED);
    if (!fn)
        fn = vfs_slot(fop, FOP_ITERATE);
    if (!fn)
        return -VFS_ENOTDIR;
    return ((int (*)(struct file *, void *))fn)(file, ctx);
}

/* 命令处理 */
static int vfs_parse_uint(const char *s, u32 *out)
{
    u32 v = 0;
    int any = 0;
    if (!s)
        return -1;
    while (*s >= '0' && *s <= '9') {
        u32 d = (u32)(*s - '0');
        if (v > (0xffffffffU - d) / 10)
            return -1;
        v = v * 10 + d;
        s++;
        any = 1;
    }
    if (!any || *s)
        return -1;
    *out = v;
    return 0;
}
static int vfs_parse_range(const char *s, u32 *a, u32 *b)
{
    u32 first = 0, last = 0;
    const char *dash;
    char buf[16];
    unsigned int n;
    if (!s || !*s)
        return -1;
    dash = s;
    while (*dash && *dash != '-')
        dash++;
    n = (unsigned int)(dash - s);
    if (!n || n >= sizeof(buf))
        return -1;
    vfs_memcpy(buf, s, n);
    buf[n] = 0;
    if (vfs_parse_uint(buf, &first))
        return -1;
    if (!*dash) {
        last = first;
    } else {
        if (!dash[1] || vfs_parse_uint(dash + 1, &last))
            return -1;
    }
    if (last < first) {
        u32 t = first;
        first = last;
        last = t;
    }
    *a = first;
    *b = last;
    return 0;
}
/* 一条规则最多并 8 个 UID 段。 */
#define VFS_SCOPE_MAX 8
static int vfs_cmd_rule_add(int argc, char **argv)
{
    int i, hide = 0, replace = 0, merge = 0;
    u32 flags = 0;
    u32 scope[VFS_SCOPE_MAX][2];
    u32 deny_start = 0, deny_end = 0;
    int ns = 0, has_deny = 0;
    char *paths[64];
    int np = 0;
    for (i = 0; i < argc; i++) {
        const char *a = argv[i];
        if (!vfs_strcmp(a, "--hide")) {
            hide = 1;
        } else if (!vfs_strcmp(a, "--replace")) {
            replace = 1;
        } else if (!vfs_strcmp(a, "--merge")) {
            merge = 1;
        } else if (!vfs_strcmp(a, "--uid")) {
            if (i + 1 >= argc)
                return -VFS_EINVAL;
            a = argv[++i];
            if (ns >= VFS_SCOPE_MAX)
                return -VFS_EINVAL;
            if (!vfs_strcmp(a, "all")) {
                scope[ns][0] = 0;
                scope[ns][1] = 0xffffffffU;
            } else if (vfs_parse_range(a, &scope[ns][0], &scope[ns][1])) {
                return -VFS_EINVAL;
            }
            ns++;
        } else if (!vfs_strcmp(a, "--uid-except")) {
            if (i + 1 >= argc)
                return -VFS_EINVAL;
            if (vfs_parse_range(argv[++i], &deny_start, &deny_end))
                return -VFS_EINVAL;
            has_deny = 1;
        } else if (a[0] == '/') {
            if (np >= 64)
                return -VFS_EINVAL;
            paths[np++] = (char *)a;
        } else {
            return -VFS_EINVAL;
        }
    }
    if ((hide + replace + merge) != 1)
        return -VFS_EINVAL;
    if (hide)
        flags = VFS_FLAG_HIDE;
    else if (replace)
        flags = VFS_FLAG_REPLACE;
    /* --hide 恰好一个路径；--merge / --replace 恰好一对路径。 */
    if (hide) {
        if (np != 1)
            return -VFS_EINVAL;
    } else if (np != 2) {
        return -VFS_EINVAL;
    }
    /* 缺省：作用于所有 UID。 */
    if (!ns) {
        scope[0][0] = 0;
        scope[0][1] = 0;
        ns = 1;
    }
    /* --uid-except 必须落在某个 --uid 段内。 */
    if (has_deny) {
        for (i = 0; i < ns; i++)
            if (deny_start >= scope[i][0] && deny_end <= scope[i][1])
                break;
        if (i == ns)
            return -VFS_EINVAL;
    }
    /* 每个 UID 段生成一条规则。 */
    for (i = 0; i < ns; i++) {
        u32 ds = 0, de = 0;
        int rc;
        if (has_deny && deny_start >= scope[i][0] && deny_end <= scope[i][1]) {
            ds = deny_start;
            de = deny_end;
        }
        if (hide)
            rc = vfs_add_rule(paths[0], 0, flags, scope[i][0], scope[i][1],
                             ds, de);
        else
            rc = vfs_add_rule(paths[0], paths[1], flags, scope[i][0],
                             scope[i][1], ds, de);
        if (rc)
            return rc;
    }
    return 0;
}
static void vfs_cmd_rule_list(int activated_only)
{
    struct vfs_rule *r;
    for (r = g_rules; r; r = r->next) {
        char vp[VFS_PATH_MAX], rp[VFS_PATH_MAX];
        u32 flags = 0, us = 0, ue = 0, ds = 0, de = 0;
        int active = 0, pending = 0, has_rp = 0;
        unsigned long fl;
        vp[0] = 0;
        rp[0] = 0;
        fl = vfs_lock_irqsave(&g_rule_lock);
        if (r->active) {
            int n;
            active = 1;
            pending = r->pending;
            flags = r->flags;
            us = r->uid_start;
            ue = r->uid_end;
            ds = r->deny_start;
            de = r->deny_end;
            if (r->original_path) {
                n = (int)vfs_strlen(r->original_path);
                if (n >= (int)sizeof(vp)) n = (int)sizeof(vp) - 1;
                vfs_memcpy(vp, r->original_path, (size_t)n);
                vp[n] = 0;
            }
            if (r->new_path) {
                n = (int)vfs_strlen(r->new_path);
                if (n >= (int)sizeof(rp)) n = (int)sizeof(rp) - 1;
                vfs_memcpy(rp, r->new_path, (size_t)n);
                rp[n] = 0;
                has_rp = 1;
            }
        }
        vfs_unlock_irqrestore(&g_rule_lock, fl);
        if (!active || (activated_only && pending))
            continue;
        vfs_out_str(vp);
        if (flags & VFS_FLAG_HIDE) {
            vfs_out_str(" (隐藏)");
        } else {
            vfs_out_str(" -> ");
            vfs_out_str(has_rp ? rp : "?");
            if (flags & VFS_FLAG_REPLACE)
                vfs_out_str(" (替换)");
        }
        if (us || ue) {
            vfs_out_str(" [UID：");
            if (us == ue) {
                vfs_out_int(us);
            } else {
                vfs_out_int(us);
                vfs_out_str("-");
                vfs_out_int(ue);
            }
            if (ds) {
                vfs_out_str(" 排除 ");
                if (ds == de) {
                    vfs_out_int(ds);
                } else {
                    vfs_out_int(ds);
                    vfs_out_str("-");
                    vfs_out_int(de);
                }
            }
            vfs_out_str("]");
        }
        vfs_out_str("\n");
    }
}
static int vfs_tokenize(char *line, char **argv, int max);
static void vfs_cmd_rule_del(int argc, char **argv)
{
    int i;
    u32 scope[VFS_SCOPE_MAX][2];
    u32 deny_start = 0, deny_end = 0;
    int ns = 0, has_deny = 0;
    char *paths[64];
    int np = 0;
    for (i = 0; i < argc; i++) {
        const char *a = argv[i];
        if (!vfs_strcmp(a, "--uid")) {
            if (i + 1 >= argc)
                return;
            a = argv[++i];
            if (ns >= VFS_SCOPE_MAX)
                return;
            if (!vfs_strcmp(a, "all")) {
                scope[ns][0] = 0;
                scope[ns][1] = 0xffffffffU;
            } else if (vfs_parse_range(a, &scope[ns][0], &scope[ns][1])) {
                return;
            }
            ns++;
        } else if (!vfs_strcmp(a, "--uid-except")) {
            if (i + 1 >= argc)
                return;
            if (vfs_parse_range(argv[++i], &deny_start, &deny_end))
                return;
            has_deny = 1;
        } else if (a[0] == '/') {
            if (np >= 64)
                return;
            paths[np++] = (char *)a;
        } else {
            return;
        }
    }
    if (has_deny && !ns) {
        vfs_out_str("错误：--uid-except 需要配合 --uid\n");
        return;
    }
    for (i = 0; i < np; i++) {
        if (!ns) {
            /* 不写 UID：删该路径的全部规则。 */
            if (vfs_del_rule(paths[i], 0, 0, 0, 0, 0))
                vfs_out_str("错误：没有这条规则\n");
        } else {
            int j;
            for (j = 0; j < ns; j++) {
                u32 ds = 0, de = 0;
                if (has_deny && deny_start >= scope[j][0] &&
                    deny_end <= scope[j][1]) {
                    ds = deny_start;
                    de = deny_end;
                }
                if (vfs_del_rule(paths[i], scope[j][0], scope[j][1],
                                ds, de, 1))
                    vfs_out_str("错误：没有这条规则\n");
            }
        }
    }
}
static void vfs_cmd_exec(char *line)
{
    char *argv[64];
    int argc = vfs_tokenize(line, argv, 64);
    if (!argc)
        return;
    if (!vfs_strcmp(argv[0], "add")) {
        if (vfs_cmd_rule_add(argc - 1, argv + 1))
            vfs_out_str("错误：添加失败\n");
        return;
    }
    if (!vfs_strcmp(argv[0], "del")) {
        vfs_cmd_rule_del(argc - 1, argv + 1);
        return;
    }
    if (!vfs_strcmp(argv[0], "list")) {
        vfs_cmd_rule_list(0);
        return;
    }
    if (!vfs_strcmp(argv[0], "status")) {
        vfs_out_str(VFS_NAME);
        vfs_out_str(" ");
        vfs_out_str(VFS_VER);
        vfs_out_str("\n");
        vfs_cmd_rule_list(1);
        return;
    }
    if (!vfs_strcmp(argv[0], "clear")) {
        vfs_clear_rule();
        return;
    }
}
/* 支持单/双引号和反斜杠的空格分词。 */
static int vfs_tokenize(char *line, char **argv, int max)
{
    char *p = line;
    int argc = 0;
    while (*p && argc < max) {
        char *w;
        while (*p == ' ' || *p == '\t')
            p++;
        if (!*p)
            break;
        argv[argc++] = w = p;
        while (*p && *p != ' ' && *p != '\t') {
            if (*p == '\'' || *p == '"') {
                char q = *p++;
                while (*p && *p != q)
                    *w++ = *p++;
                if (*p == q)
                    p++;
            } else if (*p == '\\' && p[1]) {
                p++;
                *w++ = *p++;
            } else {
                *w++ = *p++;
            }
        }
        if (*p)
            p++;
        *w = 0;
    }
    return argc;
}

static void vfs_cmd_run(char *cmd)
{
    char *line = cmd;
    vfs_out_reset();
    while (*line) {
        char *end = line;
        while (*end && *end != '\n')
            end++;
        if (*end)
            *end++ = 0;
        while (*line == ' ' || *line == '\t')
            line++;
        if (*line)
            vfs_cmd_exec(line);
        line = end;
    }
}
/* proc 节点 */
static long vfs_proc_read(void *file, char __user *buf, unsigned long count, long *ppos)
{
    char tmp[512];
    unsigned long n = 0;
    unsigned long fl;
    int copied;
    (void)file;
    (void)ppos;
    if (current_uid() != 0)
        return -VFS_EPERM;
    if (g_paused)
        return -VFS_EIO;
    fl = vfs_lock_irqsave(&g_out_lock);
    if (g_out && g_out_pos < g_out_len) {
        n = g_out_len - g_out_pos;
        if (n > count)
            n = count;
        if (n > sizeof(tmp))
            n = sizeof(tmp);
        vfs_memcpy(tmp, g_out + g_out_pos, n);
        g_out_pos += (unsigned int)n;
        if (g_out_pos >= g_out_len) {
            g_out_len = 0;
            g_out_pos = 0;
        }
    }
    vfs_unlock_irqrestore(&g_out_lock, fl);
    if (!n)
        return 0;
    copied = compat_copy_to_user(buf, tmp, (int)n);
    return copied > 0 ? copied : -VFS_EIO;
}
static long vfs_proc_write(void *file, const char __user *buf, unsigned long count, long *ppos)
{
    char *cmd;
    long n;
    (void)file;
    (void)ppos;
    if (current_uid() != 0)
        return -VFS_EPERM;
    if (g_paused)
        return -VFS_EIO;
    if (!count)
        return 0;
    if (count > 65536)
        return -VFS_EINVAL;
    cmd = (char *)g_kmalloc(count + 1, VFS_GFP_KERNEL);
    if (!cmd)
        return -VFS_ENOMEM;
    n = compat_strncpy_from_user(cmd, buf, (long)count);
    if (n <= 0) {
        g_kfree(cmd);
        return -VFS_EIO;
    }
    cmd[count] = 0;
    vfs_cmd_run(cmd);
    g_kfree(cmd);
    return (long)count;
}
static int vfs_proc_open(void *inode, void *file)
{
    unsigned long fl;
    if (g_unloading)
        return -VFS_EIO;
    fl = vfs_lock_irqsave(&g_open_lock);
    g_proc_open_count++;
    vfs_unlock_irqrestore(&g_open_lock, fl);
    (void)inode;
    (void)file;
    return 0;
}
static void vfs_drop_proc_dentry(void)
{
    struct vfs_path pp;
    if (!g_active)
        return;
    vfs_memset(&pp, 0, sizeof(pp));
    if (g_kern_path("/proc", VFS_LOOKUP_FOLLOW | VFS_LOOKUP_DIRECTORY, &pp))
        return;
    vfs_drop_dentry(pp.dentry, VFS_NAME);
    g_path_put(&pp);
}
static int vfs_proc_release(void *inode, void *file)
{
    unsigned long fl = vfs_lock_irqsave(&g_open_lock);
    if (g_proc_open_count > 0)
        g_proc_open_count--;
    vfs_unlock_irqrestore(&g_open_lock, fl);
    vfs_drop_proc_dentry();
    (void)inode;
    (void)file;
    return 0;
}
/* 静态 proc fops（4.19: read@16, write@24） */
static void *g_proc_fops[FOP_SLOTS];
/* offset 探测 */
/* probe 路径可能使用的目录 iops；按数据符号地址匹配，无需解引用。 */
static const char *const vfs_dir_ops_syms[] = {
    "ext4_dir_inode_operations",
    "erofs_dir_inode_operations",
    "f2fs_dir_inode_operations",
    "proc_dir_inode_operations",
    "shmem_dir_inode_operations",
    "simple_dir_inode_operations",
    "tmpfs_dir_inode_operations",
    "devtmpfs_dir_inode_operations",
    0,
};
static int vfs_match_ptr(void *inode, unsigned long val, unsigned int *off)
{
    unsigned int o;
    if (!val)
        return 0;
    for (o = 0; o + sizeof(void *) <= 512; o += sizeof(void *)) {
        if (*(unsigned long *)((char *)inode + o) == val) {
            *off = o;
            return 1;
        }
    }
    return 0;
}
static int vfs_match_iop_table(void *inode, unsigned long lo, unsigned long hi,
                              unsigned long lookup, unsigned int *off)
{
    unsigned int o;
    if (!lo || !hi || lo >= hi)
        return 0;
    for (o = 0; o + sizeof(void *) <= 512; o += sizeof(void *)) {
        unsigned long p = *(unsigned long *)((char *)inode + o);
        if (p < lo || p >= hi || (p & 7))
            continue;
        if (*(unsigned long *)p == lookup) {
            *off = o;
            return 1;
        }
    }
    return 0;
}
static void vfs_detect_getattr_slot(void *inode)
{
    static const char *const getattr_syms[] = {
        "ext4_getattr", "ext4_getattr.cfi_jt",
        "f2fs_getattr", "f2fs_getattr.cfi_jt",
        "erofs_getattr", "erofs_getattr.cfi_jt",
        "shmem_getattr", "shmem_getattr.cfi_jt",
        "simple_getattr", "simple_getattr.cfi_jt",
        0,
    };
    void *iop;
    int k, i;
    if (!g_off_iop || !inode)
        return;
    iop = *(void **)((char *)inode + g_off_iop);
    if (!iop)
        return;
    for (k = 0; getattr_syms[k]; k++) {
        unsigned long a = kallsyms_lookup_name(getattr_syms[k]);
        if (!a)
            continue;
        for (i = 0; i < IOP_SLOTS; i++) {
            if (((unsigned long *)iop)[i] == a) {
                g_iop_getattr = (unsigned int)i;
                g_gat_src = getattr_syms[k];
                return;
            }
        }
    }
}
static int vfs_discover(void)
{
    struct file *f = 0;
    void *inode;
    void *fop;
    const char *probe[] = { "/system/etc/hosts", 0 };
    const char *dirprobe[] = { "/system", 0 };
    const char *lookup_syms[] = { "ext4_lookup", "erofs_lookup", "f2fs_lookup", "proc_lookup",
                                  "simple_lookup", "shmem_lookup", 0 };
    unsigned long stext, kend;
    int i, j, k;
    for (i = 0; probe[i] && !f; i++) {
        struct file *t = g_filp_open ? g_filp_open(probe[i], VFS_O_RDONLY, 0) : 0;
        if (t && (unsigned long)t < (unsigned long)-4095)
            f = t;
    }
    if (!f) {
        printk("VirtualFileSystem: 探测：无探测文件\n");
        return -VFS_ENOENT;
    }
    inode = *(void **)((char *)f + F_INODE);
    fop = *(void **)((char *)f + F_OP);
    if (!inode || !fop) {
        g_fput(f);
        return -VFS_ENOENT;
    }
    if (!vfs_match_ptr(inode, (unsigned long)fop, &g_off_ifop)) {
        printk("VirtualFileSystem: 探测：未找到 i_fop\n");
        g_fput(f);
        return -VFS_ENOENT;
    }
    stext = kallsyms_lookup_name("_stext");
    kend = kallsyms_lookup_name("_end");
    for (i = 0; dirprobe[i] && !g_off_iop; i++) {
        void *dirf = g_filp_open ? g_filp_open(dirprobe[i], VFS_O_RDONLY | VFS_O_DIRECTORY, 0) : 0;
        void *dinode;
        if (!dirf || (unsigned long)dirf >= (unsigned long)-4095)
            continue;
        dinode = *(void **)((char *)dirf + F_INODE);
        /* 1) 符号匹配，不解引用 */
        for (k = 0; vfs_dir_ops_syms[k] && !g_off_iop; k++) {
            unsigned long a = kallsyms_lookup_name(vfs_dir_ops_syms[k]);
            if (a && vfs_match_ptr(dinode, a, &g_off_iop)) {
                g_iop_src = vfs_dir_ops_syms[k];
                break;
            }
        }
        /* 2) 对已知 lookup 做有界追踪 */
        for (j = 0; lookup_syms[j] && !g_off_iop; j++) {
            unsigned long fn = kallsyms_lookup_name(lookup_syms[j]);
            if (fn)
                vfs_match_iop_table(dinode, stext, kend, fn, &g_off_iop);
        }
        g_fput(dirf);
    }
    if (!g_off_iop) {
        printk("VirtualFileSystem: 探测：未找到 i_op\n");
        g_fput(f);
        return -VFS_ENOENT;
    }
    vfs_detect_getattr_slot(inode);
    /* 探测 file::f_pos。 */
    {
        long end = g_vfs_llseek(f, 0, VFS_SEEK_END);
        if (end > 1) {
            long p = end / 2;
            unsigned int o;
            if (g_vfs_llseek(f, p, VFS_SEEK_SET) == p) {
                for (o = 0; o + sizeof(long) <= 256; o += sizeof(long)) {
                    if (*(long *)((char *)f + o) != p)
                        continue;
                    if (g_vfs_llseek(f, p + 1, VFS_SEEK_SET) != p + 1)
                        break;
                    if (*(long *)((char *)f + o) == p + 1) {
                        g_off_fpos = o;
                        break;
                    }
                }
                g_vfs_llseek(f, 0, VFS_SEEK_SET);
            }
        }
    }
    g_fput(f);
    if ((g_off_iop & 7) || (g_off_ifop & 7) || g_off_iop >= 512 || g_off_ifop >= 512) {
        printk("VirtualFileSystem: 探测：偏移错误 %u/%u\n", g_off_iop, g_off_ifop);
        return -VFS_ENOENT;
    }
    printk("VirtualFileSystem: 偏移 iop=%u ifop=%u fpos=%u gat=%u(%s) 源=%s\n",
           g_off_iop, g_off_ifop, g_off_fpos, g_iop_getattr, g_gat_src,
           g_iop_src ? g_iop_src : "bounded-chase");
    return 0;
}

/* 初始化 / 退出 */
static int vfs_resolve(void)
{
#define RES(fn, name, type)                              \
    do {                                                 \
        fn = (type)kallsyms_lookup_name(name);           \
        if (!fn) {                                       \
            printk("VirtualFileSystem: 缺少符号 %s\n", name); \
            return -VFS_ENOSYS;                           \
        }                                                \
    } while (0)
    if (!kallsyms_lookup_name) {
        printk("VirtualFileSystem: kallsyms_lookup_name 不可用\n");
        return -VFS_ENOSYS;
    }
    RES(g_kern_path, "kern_path", vfs_kern_path_fn);
    RES(g_path_put, "path_put", vfs_path_put_fn);
    RES(g_filp_open, "filp_open", vfs_filp_open_fn);
    RES(g_fput, "fput", vfs_fput_fn);
    RES(g_vfs_read, "vfs_read", vfs_vfs_read_fn);
    RES(g_vfs_write, "vfs_write", vfs_vfs_write_fn);
    RES(g_vfs_llseek, "vfs_llseek", vfs_vfs_llseek_fn);
    RES(g_vfs_getattr, "vfs_getattr_nosec", vfs_vfs_getattr_fn);
    RES(g_vfs_truncate, "vfs_truncate", vfs_vfs_truncate_fn);
    g_vfs_get_link = (vfs_vfs_get_link_fn)kallsyms_lookup_name("vfs_get_link");
    g_vfs_fadvise = (vfs_vfs_fadvise_fn)kallsyms_lookup_name("vfs_fadvise");
    g_vfs_copy_file_range = (vfs_vfs_copy_file_range_fn)kallsyms_lookup_name("vfs_copy_file_range");
    g_d_path = (vfs_d_path_fn)kallsyms_lookup_name("d_path");
    g_mnt_want_write = (vfs_mnt_want_write_fn)kallsyms_lookup_name("mnt_want_write");
    g_mnt_drop_write = (vfs_mnt_drop_write_fn)kallsyms_lookup_name("mnt_drop_write");
    g_kthread_create = (vfs_kthread_create_fn)kallsyms_lookup_name("kthread_create_on_node");
    g_kthread_stop = (vfs_kthread_stop_fn)kallsyms_lookup_name("kthread_stop");
    g_kthread_should_stop = (vfs_kthread_should_stop_fn)kallsyms_lookup_name("kthread_should_stop");
    g_wake_up_process = (vfs_wake_up_process_fn)kallsyms_lookup_name("wake_up_process");
    g_prepare_cred = (vfs_prepare_cred_fn)kallsyms_lookup_name("prepare_kernel_cred");
    g_override_creds = (vfs_override_creds_fn)kallsyms_lookup_name("override_creds");
    g_revert_creds = (vfs_revert_creds_fn)kallsyms_lookup_name("revert_creds");
    g_abort_creds = (vfs_abort_creds_fn)kallsyms_lookup_name("abort_creds");
    g_down_write = (vfs_rwsem_op_fn)kallsyms_lookup_name("down_write");
    g_up_write = (vfs_rwsem_op_fn)kallsyms_lookup_name("up_write");
    g_notify_change = (vfs_notify_change_fn)kallsyms_lookup_name("notify_change");
    g_notify_change2 = (vfs_notify_change2_fn)kallsyms_lookup_name("notify_change2");
    RES(g_new_inode, "new_inode", vfs_new_inode_fn);
    RES(g_d_add, "d_add", vfs_d_add_fn);
    RES(g_d_invalidate, "d_invalidate", vfs_d_invalidate_fn);
    RES(g_iput, "iput", vfs_iput_fn);
    g_igrab = (vfs_igrab_fn)kallsyms_lookup_name("igrab");
    g_d_find_alias = (vfs_d_find_alias_fn)kallsyms_lookup_name("d_find_alias");
    RES(g_dput, "dput", vfs_dput_fn);
    RES(g_lockref_get, "lockref_get", vfs_lockref_get_fn);
    g_shrink_dcache_parent = (vfs_shrink_dcache_parent_fn)
        kallsyms_lookup_name("shrink_dcache_parent");
    g_d_hash_lookup = (vfs_d_hash_lookup_fn)kallsyms_lookup_name("d_hash_and_lookup");
    g_generic_fillattr = (vfs_generic_fillattr_fn)kallsyms_lookup_name("generic_fillattr");
    g_generic_permission = (vfs_generic_permission_fn)kallsyms_lookup_name("generic_permission");
    g_inode_getsecurity = (vfs_inode_getsec_fn)kallsyms_lookup_name("security_inode_getsecurity");
    g_inode_setsecurity = (vfs_inode_setsec_fn)kallsyms_lookup_name("security_inode_setsecurity");
    g_getsecctx = (vfs_getsecctx_fn)kallsyms_lookup_name("security_inode_getsecctx");
    g_notifysecctx = (vfs_notifysecctx_fn)kallsyms_lookup_name("security_inode_notifysecctx");
    g_release_secctx = (vfs_release_secctx_fn)kallsyms_lookup_name("security_release_secctx");
    g_getsecid = (vfs_getsecid_fn)kallsyms_lookup_name("security_inode_getsecid");
    RES(g_proc_create, "proc_create", vfs_proc_create_fn);
    RES(g_proc_remove, "remove_proc_entry", vfs_proc_remove_fn);
    g_kmalloc = (vfs_kmalloc_fn)kallsyms_lookup_name("__kmalloc");
    if (!g_kmalloc)
        g_kmalloc = (vfs_kmalloc_fn)kallsyms_lookup_name("kmalloc");
    if (!g_kmalloc) {
        printk("VirtualFileSystem: 缺少符号 kmalloc\n");
        return -VFS_ENOSYS;
    }
    RES(g_kfree, "kfree", vfs_kfree_fn);
#undef RES
    g_mutex_init = (vfs_mutex_init_fn)kallsyms_lookup_name("__mutex_init");
    g_mutex_lock = (vfs_mutex_op_fn)kallsyms_lookup_name("mutex_lock");
    g_mutex_unlock = (vfs_mutex_op_fn)kallsyms_lookup_name("mutex_unlock");
    g_msleep = (vfs_msleep_fn)kallsyms_lookup_name("msleep");
    g_make_bad_inode = (vfs_make_bad_inode_fn)kallsyms_lookup_name("make_bad_inode");
    g_clear_inode = (vfs_clear_inode_fn)kallsyms_lookup_name("clear_inode");
    g_evict_fns[0] = (void *)kallsyms_lookup_name("f2fs_evict_inode");
    g_evict_fns[1] = (void *)kallsyms_lookup_name("f2fs_evict_inode.cfi_jt");
    g_evict_fns[2] = (void *)kallsyms_lookup_name("ext4_evict_inode");
    g_evict_fns[3] = (void *)kallsyms_lookup_name("ext4_evict_inode.cfi_jt");
    g_drop_fns[0] = (void *)kallsyms_lookup_name("f2fs_drop_inode");
    g_drop_fns[1] = (void *)kallsyms_lookup_name("f2fs_drop_inode.cfi_jt");
    g_drop_fns[2] = (void *)kallsyms_lookup_name("ext4_drop_inode");
    g_drop_fns[3] = (void *)kallsyms_lookup_name("ext4_drop_inode.cfi_jt");
    g_kernfs_sops = (void *)kallsyms_lookup_name("kernfs_sops");
    g_truncate_pages = (vfs_truncate_pages_fn)kallsyms_lookup_name("truncate_inode_pages_final");
    g_spin_lock = (vfs_spin_lock_fn)kallsyms_lookup_name("_raw_spin_lock_irqsave");
    g_spin_unlock = (vfs_spin_unlock_fn)kallsyms_lookup_name("_raw_spin_unlock_irqrestore");
    g_sync_rcu = (vfs_sync_rcu_fn)kallsyms_lookup_name("synchronize_rcu");
    return 0;
}
static int vfs_start(void)
{
    int i, err;
    vfs_memset(g_states, 0, sizeof(g_states));
    vfs_memset(g_opens, 0, sizeof(g_opens));
    g_rules = 0;
    g_rule_count = 0;
    g_rule_total = 0;
    g_inflight = 0;
    g_unloading = 0;
    g_finalizing = 0;
    g_proc_open_count = 0;
    g_update_total = 0;
    g_synth_total = 0;
    if (g_mutex_init && g_mutex_lock && g_mutex_unlock) {
        g_mutex_init(g_cmd_mutex, VFS_NAME, 0);
        g_cmd_mutex_ok = 1;
    } else {
        g_cmd_mutex_ok = 0;
    }
    g_child_total = 0;
    g_extra_total = 0;
    g_state_count = 0;
    g_str_bytes = 0;
    g_open_count = 0;
    g_gat_depth = g_open_depth = g_iter_depth = 0;
    g_out = 0;
    g_out_len = g_out_pos = 0;
    g_active = 0;
    g_core_ready = 0;
    g_sop_thread = 0;
    g_sop_restore_wanted = 0;
    err = vfs_resolve();
    if (err)
        return err;
    vfs_dops_init();
    vfs_dops_probe();
    err = vfs_discover();
    if (err)
        return err;
#ifdef VFS_PROBE
    printk("VirtualFileSystem: 探测通过 iop=%u ifop=%u 源=%s stext=%lx end=%lx\n",
           g_off_iop, g_off_ifop, g_iop_src ? g_iop_src : "bounded-chase",
           kallsyms_lookup_name("_stext"), kallsyms_lookup_name("_end"));
    g_active = 0;
    g_core_ready = 0;
    return 0;
#endif
    for (i = 0; i < FOP_SLOTS; i++)
        g_proc_fops[i] = 0;
    g_proc_fops[FOP_READ] = (void *)vfs_proc_read;
    g_proc_fops[FOP_WRITE] = (void *)vfs_proc_write;
    g_proc_fops[FOP_OPEN] = (void *)vfs_proc_open;
    g_proc_fops[FOP_RELEASE] = (void *)vfs_proc_release;
    if (!g_proc_create(VFS_NAME, 0600, 0, g_proc_fops)) {
        printk("VirtualFileSystem: 创建 /proc/VirtualFileSystem 失败\n");
        return -VFS_ENOSYS;
    }
    err = vfs_mut_install();
    if (err) {
        printk("VirtualFileSystem: 安装 mutation hook 失败 %d\n", err);
        g_proc_remove(VFS_NAME, 0);
        return err;
    }
    g_core_ready = 1;
    if (g_kthread_create && g_kthread_stop && g_kthread_should_stop &&
        g_wake_up_process && g_msleep) {
        void *t = g_kthread_create(vfs_sop_thread_fn, 0, -1, "vfs-sop");
        if (t && !vfs_is_err_ptr(t)) {
            g_sop_thread = t;
            g_wake_up_process(t);
            printk("VirtualFileSystem: s_op 恢复线程已启动\n");
        }
    }
    g_active = 1;
#ifdef VFS_PROBE
    printk("VirtualFileSystem: 探测构建\n");
#else
    printk("VirtualFileSystem: 已加载 (%s)\n", VFS_VER);
#endif
    return 0;
}
static void vfs_wait_refs(void)
{
    int ticks = 0;
    for (;;) {
        unsigned long fl;
        int opens, procs;
        fl = vfs_lock_irqsave(&g_open_lock);
        opens = g_open_count;
        procs = g_proc_open_count;
        vfs_unlock_irqrestore(&g_open_lock, fl);
        if (!opens && !procs)
            return;
        if ((ticks++ % 10) == 0)
            printk("VirtualFileSystem: 卸载等待 打开=%d 进程=%d\n", opens, procs);
        if (g_msleep)
            g_msleep(1000);
    }
}
static void vfs_wait_inflight(void)
{
    int ticks = 0;
    for (;;) {
        unsigned long fl;
        int inflight;
        fl = vfs_lock_irqsave(&g_gate_lock);
        inflight = g_inflight;
        vfs_unlock_irqrestore(&g_gate_lock, fl);
        if (!inflight)
            return;
        if ((ticks++ % 10) == 0)
            printk("VirtualFileSystem: 卸载等待在途=%d\n", inflight);
        if (g_msleep)
            g_msleep(10);
    }
}
static void vfs_drain_opens(void)
{
    int i;
    for (i = 0; i < VFS_HASH; i++) {
        struct vfs_open *o = g_opens[i];
        g_opens[i] = 0;
        while (o) {
            struct vfs_open *nx = o->next;
            void *file = o->file;
            if (file) {
                if (o->synthetic && o->inode && g_make_bad_inode) {
                    g_make_bad_inode((struct inode *)o->inode);
                    *(void **)((char *)file + F_OP) = vfs_inode_fop(o->inode);
                } else if (o->orig_fop) {
                    *(void **)((char *)file + F_OP) = o->orig_fop;
                }
            }
            if (o->rfile)
                g_fput((struct file *)o->rfile);
            o->rfile = 0;
            o->dead = 1;
            o = nx;
        }
    }
    g_open_count = 0;
}
static void vfs_restore_states(void)
{
    int i;
    for (i = 0; i < VFS_HASH; i++) {
        struct vfs_state *st = g_states[i];
        while (st) {
            struct vfs_state *nx = st->next;
            if (!st->synthetic && st->inode) {
                if (st->fake_iop)
                    vfs_inode_set_iop(st->inode, st->orig_iop);
                if (st->fake_fop)
                    vfs_inode_set_fop(st->inode, st->orig_fop);
            }
            if (!st->synthetic && st->inode_ref) {
                g_iput((struct inode *)st->inode_ref);
                st->inode_ref = 0;
            }
            if (st->backing) {
                g_iput((struct inode *)st->backing);
                st->backing = 0;
            }
            vfs_release_entry_backings(st);
            if (st->new_dir_file)
                g_fput((struct file *)st->new_dir_file);
            st->active = 0;
            st = nx;
        }
    }
}
static void vfs_stop(void)
{
    if (!g_core_ready) {
        g_active = 0;
        g_deferred_start = 0;
        return;
    }
    g_unloading = 1;
    g_sop_restore_wanted = 0;
    if (g_sop_thread && g_kthread_stop) {
        g_kthread_stop(g_sop_thread);
        g_sop_thread = 0;
    }
    if (g_pending_cred) {
        if (g_abort_creds)
            g_abort_creds(g_pending_cred);
        g_pending_cred = 0;
    }
    g_proc_remove(VFS_NAME, 0);
    printk("VirtualFileSystem: 卸载：等待持有者退出\n");
    vfs_wait_refs();
    g_active = 0;
    vfs_gate_close();
    vfs_wait_inflight();
    vfs_drain_opens();
    vfs_dops_close();
    vfs_clear_rule();
    if (g_sync_rcu)
        g_sync_rcu();
    vfs_wait_synthetic_gone();
    vfs_restore_states();
    vfs_restore_sops();
    vfs_mut_uninstall();
    vfs_out_reset();
    g_core_ready = 0;
    g_deferred_start = 0;
    printk("VirtualFileSystem: 已卸载\n");
}
static int vfs_early_event(const char *event)
{
    if (!event)
        return 0;
    return !vfs_strcmp(event, "pre-kernel-init") ||
           !vfs_strcmp(event, "paging-init") ||
           !vfs_strcmp(event, "post-kernel-init");
}
static long vfs_event(const char *event, const char *args, void *reserved)
{
    (void)args;
    (void)reserved;
    if (!g_deferred_start || g_core_ready)
        return 0;
    if (event && !vfs_strcmp(event, "post-fs-data")) {
        int err = vfs_start();
        if (err)
            printk("VirtualFileSystem: post-fs-data 初始化失败 %d\n", err);
        else
            g_deferred_start = 0;
        return err;
    }
    return 0;
}
static long vfs_init(const char *args, const char *event, void *reserved)
{
    int err;
    (void)args;
    (void)reserved;
    if (vfs_early_event(event)) {
        g_deferred_start = 1;
        printk("VirtualFileSystem: 延迟到 post-fs-data 初始化\n");
        return 0;
    }
    printk("VirtualFileSystem: 初始化 kpver=0x%x\n", (unsigned int)kpver);
    err = vfs_start();
    if (err) {
        printk("VirtualFileSystem: 初始化失败 %d\n", err);
        vfs_stop();
        return err;
    }
    return 0;
}
static long vfs_exit(void *reserved)
{
    (void)reserved;
    vfs_stop();
    return 0;
}
KPM_NAME(VFS_NAME);
KPM_VERSION("0.1");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("FreeAsCrazy");
KPM_DESCRIPTION("虚拟文件系统：通过/proc/VirtualFileSystem控制，按UID应用规则，支持合并、隐藏、替换文件");
KPM_INIT(vfs_init);
KPM_EVENT(vfs_event);
KPM_EXIT(vfs_exit);
