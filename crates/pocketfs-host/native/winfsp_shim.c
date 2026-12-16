#include <winfsp/winfsp.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    UINT32 FileAttributes;
    UINT64 AllocationSize;
    UINT64 FileSize;
    UINT64 CreationTime;
    UINT64 LastAccessTime;
    UINT64 LastWriteTime;
    UINT64 ChangeTime;
    UINT64 IndexNumber;
} PocketFsFileInfo;

typedef struct {
    NTSTATUS (*get_volume_info)(void* user_data, UINT64* total_size, UINT64* free_size);
    NTSTATUS (*get_security_by_name)(void* user_data, const WCHAR* file_name, UINT32* out_attrs);
    NTSTATUS (*open)(void* user_data, const WCHAR* file_name, UINT32 create_options, UINT32 granted_access, void** out_ctx, PocketFsFileInfo* out_info);
    NTSTATUS (*create)(void* user_data, const WCHAR* file_name, UINT32 create_options, UINT32 granted_access, UINT32 file_attrs, void** out_ctx, PocketFsFileInfo* out_info);
    NTSTATUS (*overwrite)(void* user_data, void* file_ctx, UINT32 file_attrs, BOOLEAN replace_attrs, PocketFsFileInfo* out_info);
    void (*cleanup)(void* user_data, void* file_ctx, const WCHAR* file_name, ULONG flags);
    void (*close)(void* user_data, void* file_ctx);
    NTSTATUS (*read)(void* user_data, void* file_ctx, void* buffer, UINT64 offset, ULONG length, ULONG* bytes_read);
    NTSTATUS (*write)(void* user_data, void* file_ctx, const void* buffer, UINT64 offset, ULONG length, BOOLEAN write_to_eof, BOOLEAN constrained_io, ULONG* bytes_written, PocketFsFileInfo* out_info);
    NTSTATUS (*flush)(void* user_data, void* file_ctx, PocketFsFileInfo* out_info);
    NTSTATUS (*get_file_info)(void* user_data, void* file_ctx, PocketFsFileInfo* out_info);
    NTSTATUS (*set_basic_info)(void* user_data, void* file_ctx, UINT64 last_write_time, PocketFsFileInfo* out_info);
    NTSTATUS (*set_file_size)(void* user_data, void* file_ctx, UINT64 new_size, BOOLEAN set_alloc_size, PocketFsFileInfo* out_info);
    NTSTATUS (*can_delete)(void* user_data, void* file_ctx, const WCHAR* file_name);
    NTSTATUS (*rename)(void* user_data, void* file_ctx, const WCHAR* file_name, const WCHAR* new_file_name, BOOLEAN replace_if_exists);
    NTSTATUS (*read_dir_begin)(void* user_data, void* file_ctx, void** out_iter);
    int (*read_dir_next)(void* iter, WCHAR* name_buf, UINT32 name_buf_chars, PocketFsFileInfo* out_info);
    void (*read_dir_end)(void* iter);
} PocketFsCallbacks;

typedef struct {
    void* user_data;
    PocketFsCallbacks cb;
    WCHAR volume_label[32];
    FSP_FILE_SYSTEM* fs;
} PocketFsMount;

typedef struct {
    void* rust_ctx;
    PVOID dir_buffer;
} ShimFileCtx;

static void copy_file_info(const PocketFsFileInfo* src, FSP_FSCTL_FILE_INFO* dst) {
    memset(dst, 0, sizeof(*dst));
    dst->FileAttributes = src->FileAttributes;
    dst->AllocationSize = src->AllocationSize;
    dst->FileSize = src->FileSize;
    dst->CreationTime = src->CreationTime;
    dst->LastAccessTime = src->LastAccessTime;
    dst->LastWriteTime = src->LastWriteTime;
    dst->ChangeTime = src->ChangeTime;
    dst->IndexNumber = src->IndexNumber;
}

static NTSTATUS GetVolumeInfo(FSP_FILE_SYSTEM* FileSystem, FSP_FSCTL_VOLUME_INFO* VolumeInfo) {
    PocketFsMount* m = (PocketFsMount*)FileSystem->UserContext;
    UINT64 total = 0, free_sz = 0;
    NTSTATUS st = m->cb.get_volume_info(m->user_data, &total, &free_sz);
    if (!NT_SUCCESS(st)) return st;
    VolumeInfo->TotalSize = total;
    VolumeInfo->FreeSize = free_sz;
    size_t len = wcslen(m->volume_label);
    if (len > 31) len = 31;
    VolumeInfo->VolumeLabelLength = (UINT16)(len * sizeof(WCHAR));
    memcpy(VolumeInfo->VolumeLabel, m->volume_label, VolumeInfo->VolumeLabelLength);
    return STATUS_SUCCESS;
}

static NTSTATUS GetSecurityByName(
    FSP_FILE_SYSTEM* FileSystem,
    PWSTR FileName,
    PUINT32 PFileAttributes,
    PSECURITY_DESCRIPTOR SecurityDescriptor,
    PSIZE_T PSecurityDescriptorSize) {
    PocketFsMount* m = (PocketFsMount*)FileSystem->UserContext;
    UINT32 attrs = 0;
    NTSTATUS st = m->cb.get_security_by_name(m->user_data, FileName, &attrs);
    if (!NT_SUCCESS(st)) return st;
    if (PFileAttributes) *PFileAttributes = attrs;
    if (PSecurityDescriptorSize) *PSecurityDescriptorSize = 0;
    return STATUS_SUCCESS;
}

static NTSTATUS Open(
    FSP_FILE_SYSTEM* FileSystem,
    PWSTR FileName,
    UINT32 CreateOptions,
    UINT32 GrantedAccess,
    PVOID* PFileContext,
    FSP_FSCTL_FILE_INFO* FileInfo) {
    PocketFsMount* m = (PocketFsMount*)FileSystem->UserContext;
    void* rust_ctx = NULL;
    PocketFsFileInfo info;
    memset(&info, 0, sizeof(info));
    NTSTATUS st = m->cb.open(m->user_data, FileName, CreateOptions, GrantedAccess, &rust_ctx, &info);
    if (!NT_SUCCESS(st)) return st;
    ShimFileCtx* c = (ShimFileCtx*)calloc(1, sizeof(ShimFileCtx));
    if (!c) {
        m->cb.close(m->user_data, rust_ctx);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    c->rust_ctx = rust_ctx;
    *PFileContext = c;
    copy_file_info(&info, FileInfo);
    return STATUS_SUCCESS;
}

static NTSTATUS Create(
    FSP_FILE_SYSTEM* FileSystem,
    PWSTR FileName,
    UINT32 CreateOptions,
    UINT32 GrantedAccess,
    UINT32 FileAttributes,
    PSECURITY_DESCRIPTOR SecurityDescriptor,
    UINT64 AllocationSize,
    PVOID* PFileContext,
    FSP_FSCTL_FILE_INFO* FileInfo) {
    PocketFsMount* m = (PocketFsMount*)FileSystem->UserContext;
    void* rust_ctx = NULL;
    PocketFsFileInfo info;
    memset(&info, 0, sizeof(info));
    NTSTATUS st = m->cb.create(m->user_data, FileName, CreateOptions, GrantedAccess, FileAttributes, &rust_ctx, &info);
    if (!NT_SUCCESS(st)) return st;
    ShimFileCtx* c = (ShimFileCtx*)calloc(1, sizeof(ShimFileCtx));
    if (!c) {
        m->cb.close(m->user_data, rust_ctx);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    c->rust_ctx = rust_ctx;
    *PFileContext = c;
    copy_file_info(&info, FileInfo);
    return STATUS_SUCCESS;
}

static NTSTATUS Overwrite(
    FSP_FILE_SYSTEM* FileSystem,
    PVOID FileContext,
    UINT32 FileAttributes,
    BOOLEAN ReplaceFileAttributes,
    UINT64 AllocationSize,
    FSP_FSCTL_FILE_INFO* FileInfo) {
    PocketFsMount* m = (PocketFsMount*)FileSystem->UserContext;
    ShimFileCtx* c = (ShimFileCtx*)FileContext;
    PocketFsFileInfo info;
    memset(&info, 0, sizeof(info));
    NTSTATUS st = m->cb.overwrite(m->user_data, c->rust_ctx, FileAttributes, ReplaceFileAttributes, &info);
    if (NT_SUCCESS(st)) copy_file_info(&info, FileInfo);
    return st;
}

static VOID Cleanup(FSP_FILE_SYSTEM* FileSystem, PVOID FileContext, PWSTR FileName, ULONG Flags) {
    PocketFsMount* m = (PocketFsMount*)FileSystem->UserContext;
    ShimFileCtx* c = (ShimFileCtx*)FileContext;
    m->cb.cleanup(m->user_data, c->rust_ctx, FileName, Flags);
}

static VOID Close(FSP_FILE_SYSTEM* FileSystem, PVOID FileContext) {
    PocketFsMount* m = (PocketFsMount*)FileSystem->UserContext;
    ShimFileCtx* c = (ShimFileCtx*)FileContext;
    if (c) {
        FspFileSystemDeleteDirectoryBuffer(&c->dir_buffer);
        m->cb.close(m->user_data, c->rust_ctx);
        free(c);
    }
}

static NTSTATUS Read(
    FSP_FILE_SYSTEM* FileSystem,
    PVOID FileContext,
    PVOID Buffer,
    UINT64 Offset,
    ULONG Length,
    PULONG PBytesTransferred) {
    PocketFsMount* m = (PocketFsMount*)FileSystem->UserContext;
    ShimFileCtx* c = (ShimFileCtx*)FileContext;
    return m->cb.read(m->user_data, c->rust_ctx, Buffer, Offset, Length, PBytesTransferred);
}

static NTSTATUS Write(
    FSP_FILE_SYSTEM* FileSystem,
    PVOID FileContext,
    PVOID Buffer,
    UINT64 Offset,
    ULONG Length,
    BOOLEAN WriteToEndOfFile,
    BOOLEAN ConstrainedIo,
    PULONG PBytesTransferred,
    FSP_FSCTL_FILE_INFO* FileInfo) {
    PocketFsMount* m = (PocketFsMount*)FileSystem->UserContext;
    ShimFileCtx* c = (ShimFileCtx*)FileContext;
    PocketFsFileInfo info;
    memset(&info, 0, sizeof(info));
    NTSTATUS st = m->cb.write(m->user_data, c->rust_ctx, Buffer, Offset, Length, WriteToEndOfFile, ConstrainedIo, PBytesTransferred, &info);
    if (NT_SUCCESS(st)) copy_file_info(&info, FileInfo);
    return st;
}

static NTSTATUS Flush(FSP_FILE_SYSTEM* FileSystem, PVOID FileContext, FSP_FSCTL_FILE_INFO* FileInfo) {
    PocketFsMount* m = (PocketFsMount*)FileSystem->UserContext;
    ShimFileCtx* c = (ShimFileCtx*)FileContext;
    PocketFsFileInfo info;
    memset(&info, 0, sizeof(info));
    NTSTATUS st = m->cb.flush(m->user_data, c ? c->rust_ctx : NULL, &info);
    if (NT_SUCCESS(st) && FileInfo) copy_file_info(&info, FileInfo);
    return st;
}

static NTSTATUS GetFileInfo(FSP_FILE_SYSTEM* FileSystem, PVOID FileContext, FSP_FSCTL_FILE_INFO* FileInfo) {
    PocketFsMount* m = (PocketFsMount*)FileSystem->UserContext;
    ShimFileCtx* c = (ShimFileCtx*)FileContext;
    PocketFsFileInfo info;
    memset(&info, 0, sizeof(info));
    NTSTATUS st = m->cb.get_file_info(m->user_data, c->rust_ctx, &info);
    if (NT_SUCCESS(st)) copy_file_info(&info, FileInfo);
    return st;
}

static NTSTATUS SetBasicInfo(
    FSP_FILE_SYSTEM* FileSystem,
    PVOID FileContext,
    UINT32 FileAttributes,
    UINT64 CreationTime,
    UINT64 LastAccessTime,
    UINT64 LastWriteTime,
    UINT64 ChangeTime,
    FSP_FSCTL_FILE_INFO* FileInfo) {
    PocketFsMount* m = (PocketFsMount*)FileSystem->UserContext;
    ShimFileCtx* c = (ShimFileCtx*)FileContext;
    PocketFsFileInfo info;
    memset(&info, 0, sizeof(info));
    /* 0 means "do not change" in WinFsp; only LastWriteTime maps onto Android's mtime. */
    NTSTATUS st = m->cb.set_basic_info(m->user_data, c->rust_ctx, LastWriteTime, &info);
    if (NT_SUCCESS(st)) copy_file_info(&info, FileInfo);
    return st;
}

static NTSTATUS SetFileSize(
    FSP_FILE_SYSTEM* FileSystem,
    PVOID FileContext,
    UINT64 NewSize,
    BOOLEAN SetAllocationSize,
    FSP_FSCTL_FILE_INFO* FileInfo) {
    PocketFsMount* m = (PocketFsMount*)FileSystem->UserContext;
    ShimFileCtx* c = (ShimFileCtx*)FileContext;
    PocketFsFileInfo info;
    memset(&info, 0, sizeof(info));
    NTSTATUS st = m->cb.set_file_size(m->user_data, c->rust_ctx, NewSize, SetAllocationSize, &info);
    if (NT_SUCCESS(st)) copy_file_info(&info, FileInfo);
    return st;
}

static NTSTATUS CanDelete(FSP_FILE_SYSTEM* FileSystem, PVOID FileContext, PWSTR FileName) {
    PocketFsMount* m = (PocketFsMount*)FileSystem->UserContext;
    ShimFileCtx* c = (ShimFileCtx*)FileContext;
    return m->cb.can_delete(m->user_data, c->rust_ctx, FileName);
}

static NTSTATUS Rename(
    FSP_FILE_SYSTEM* FileSystem,
    PVOID FileContext,
    PWSTR FileName,
    PWSTR NewFileName,
    BOOLEAN ReplaceIfExists) {
    PocketFsMount* m = (PocketFsMount*)FileSystem->UserContext;
    ShimFileCtx* c = (ShimFileCtx*)FileContext;
    return m->cb.rename(m->user_data, c->rust_ctx, FileName, NewFileName, ReplaceIfExists);
}

static NTSTATUS ReadDirectory(
    FSP_FILE_SYSTEM* FileSystem,
    PVOID FileContext,
    PWSTR Pattern,
    PWSTR Marker,
    PVOID Buffer,
    ULONG Length,
    PULONG PBytesTransferred) {
    PocketFsMount* m = (PocketFsMount*)FileSystem->UserContext;
    ShimFileCtx* c = (ShimFileCtx*)FileContext;
    NTSTATUS dir_res = STATUS_SUCCESS;

    if (FspFileSystemAcquireDirectoryBuffer(&c->dir_buffer, Marker == NULL, &dir_res)) {
        void* iter = NULL;
        dir_res = m->cb.read_dir_begin(m->user_data, c->rust_ctx, &iter);
        if (NT_SUCCESS(dir_res)) {
            union {
                FSP_FSCTL_DIR_INFO V;
                UINT8 B[sizeof(FSP_FSCTL_DIR_INFO) + 512 * sizeof(WCHAR)];
            } dir_info_buf;
            PocketFsFileInfo info;
            WCHAR name_buf[512];

            while (m->cb.read_dir_next(iter, name_buf, 512, &info)) {
                size_t nlen = wcslen(name_buf);
                if (nlen >= 512) nlen = 511;
                memset(&dir_info_buf, 0, sizeof(FSP_FSCTL_DIR_INFO));
                dir_info_buf.V.Size = (UINT16)(sizeof(FSP_FSCTL_DIR_INFO) + nlen * sizeof(WCHAR));
                copy_file_info(&info, &dir_info_buf.V.FileInfo);
                memcpy(dir_info_buf.V.FileNameBuf, name_buf, nlen * sizeof(WCHAR));
                if (!FspFileSystemFillDirectoryBuffer(&c->dir_buffer, &dir_info_buf.V, &dir_res)) {
                    break;
                }
            }
            m->cb.read_dir_end(iter);
        }
        FspFileSystemReleaseDirectoryBuffer(&c->dir_buffer);
    }

    if (!NT_SUCCESS(dir_res)) return dir_res;
    FspFileSystemReadDirectoryBuffer(&c->dir_buffer, Marker, Buffer, Length, PBytesTransferred);
    return STATUS_SUCCESS;
}

static FSP_FILE_SYSTEM_INTERFACE g_iface = {
    .GetVolumeInfo = GetVolumeInfo,
    .GetSecurityByName = GetSecurityByName,
    .Open = Open,
    .Create = Create,
    .Overwrite = Overwrite,
    .Cleanup = Cleanup,
    .Close = Close,
    .Read = Read,
    .Write = Write,
    .Flush = Flush,
    .GetFileInfo = GetFileInfo,
    .SetBasicInfo = SetBasicInfo,
    .SetFileSize = SetFileSize,
    .CanDelete = CanDelete,
    .Rename = Rename,
    .ReadDirectory = ReadDirectory,
};

NTSTATUS pocketfs_mount_start(
    const WCHAR* drive_point,
    const WCHAR* volume_label,
    void* user_data,
    const PocketFsCallbacks* cb,
    void** out_handle) {
    PocketFsMount* m = (PocketFsMount*)calloc(1, sizeof(PocketFsMount));
    if (!m) return STATUS_INSUFFICIENT_RESOURCES;
    m->user_data = user_data;
    m->cb = *cb;
    wcsncpy_s(m->volume_label, 32, volume_label ? volume_label : L"PocketFS", _TRUNCATE);

    FSP_FSCTL_VOLUME_PARAMS vp;
    memset(&vp, 0, sizeof(vp));
    vp.SectorSize = 4096;
    vp.SectorsPerAllocationUnit = 1;
    vp.VolumeCreationTime = 0;
    vp.VolumeSerialNumber = 0x504B4653;
    vp.FileInfoTimeout = 1000;
    vp.CaseSensitiveSearch = 0;
    vp.CasePreservedNames = 1;
    vp.UnicodeOnDisk = 1;
    vp.PersistentAcls = 0;
    vp.PostCleanupWhenModifiedOnly = 1;
    vp.UmFileContextIsUserContext2 = 1;
    wcscpy_s(vp.FileSystemName, sizeof(vp.FileSystemName) / sizeof(WCHAR), L"PocketFS");

    NTSTATUS st = FspFileSystemCreate(
        L"" FSP_FSCTL_DISK_DEVICE_NAME,
        &vp,
        &g_iface,
        &m->fs);
    if (!NT_SUCCESS(st)) {
        free(m);
        return st;
    }

    m->fs->UserContext = m;
    st = FspFileSystemSetMountPoint(m->fs, (PWSTR)drive_point);
    if (!NT_SUCCESS(st)) {
        FspFileSystemDelete(m->fs);
        free(m);
        return st;
    }

    st = FspFileSystemStartDispatcher(m->fs, 0);
    if (!NT_SUCCESS(st)) {
        FspFileSystemRemoveMountPoint(m->fs);
        FspFileSystemDelete(m->fs);
        free(m);
        return st;
    }

    *out_handle = m;
    return STATUS_SUCCESS;
}

void pocketfs_mount_stop(void* handle) {
    PocketFsMount* m = (PocketFsMount*)handle;
    if (!m) return;
    if (m->fs) {
        FspFileSystemStopDispatcher(m->fs);
        FspFileSystemRemoveMountPoint(m->fs);
        FspFileSystemDelete(m->fs);
    }
    free(m);
}
