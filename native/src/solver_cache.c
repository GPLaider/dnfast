/* SPDX-License-Identifier: GPL-2.0-or-later */
#define _GNU_SOURCE
#include "internal.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define DNFAST_MAX_PACKAGE_LOCATION_BYTES (UINT64_C(1024) * UINT64_C(1024))
#define DNFAST_MAX_RELATION_TEXT_BYTES (UINT64_C(1024) * UINT64_C(1024))
#define DNFAST_MAX_RELATION_SET_BYTES (UINT64_C(16) * UINT64_C(1024) * UINT64_C(1024))

#ifdef DNFAST_NATIVE_REAL
#include <solv/knownid.h>
#include <solv/pool.h>
#include <solv/repo.h>
#include <solv/repo_rpmmd.h>
#include <solv/repo_solv.h>
#include <solv/repo_write.h>
#include <solv/repodata.h>
#include <solv/selection.h>
#include <solv/solvable.h>
#include <solv/util.h>
#endif

static dnfast_status owner_check(dnfast_context *context, dnfast_error *error) {
    if (context == NULL)
        return dnfast_set_error(error, DNFAST_STATUS_INVALID_ARGUMENT,
                                "solver-cache", NULL, "context is null");
    if (!pthread_equal(context->owner, pthread_self()))
        return dnfast_set_error(error, DNFAST_STATUS_WRONG_THREAD,
                                "solver-cache", NULL, "wrong owner thread");
    return DNFAST_STATUS_OK;
}

#ifdef DNFAST_NATIVE_REAL
static Repo *find_repo(const dnfast_context *context, const char *repository_id) {
    if (context == NULL || repository_id == NULL) return NULL;
    for (int index = 1; index < context->pool->nrepos; ++index) {
        Repo *repo = context->pool->repos[index];
        if (repo != NULL && repo->name != NULL &&
            strcmp(repo->name, repository_id) == 0)
            return repo;
    }
    return NULL;
}

static Id relation_key(uint8_t kind) {
    switch (kind) {
        case 0: return SOLVABLE_REQUIRES;
        case 1: return SOLVABLE_RECOMMENDS;
        case 2: return SOLVABLE_SUPPLEMENTS;
        case 3: return SOLVABLE_ENHANCES;
        default: return 0;
    }
}

static int relation_stats(Solvable *item, uint8_t kind, size_t *count,
                          size_t *bytes) {
    Queue relations;
    queue_init(&relations);
    solvable_lookup_deparray(item, relation_key(kind), &relations, -1);
    *count = (size_t)relations.count;
    *bytes = 0;
    for (int index = 0; index < relations.count; ++index) {
        const char *text = pool_dep2str(item->repo->pool,
                                       relations.elements[index]);
        size_t length = text == NULL ? 0 : strlen(text) + 1;
        if (length == 0 || length > DNFAST_MAX_RELATION_TEXT_BYTES ||
            SIZE_MAX - *bytes < length ||
            *bytes + length > DNFAST_MAX_RELATION_SET_BYTES) {
            queue_free(&relations);
            return 0;
        }
        *bytes += length;
    }
    queue_free(&relations);
    return 1;
}

static int retained_stream(int retained_fd, const char *mode,
                           FILE **stream, struct stat *identity) {
    if (retained_fd < 0 || fstat(retained_fd, identity) != 0 ||
        !S_ISREG(identity->st_mode) || identity->st_size < 0)
        return 0;
    int duplicate = dup(retained_fd);
    if (duplicate < 0) return 0;
    *stream = fdopen(duplicate, mode);
    if (*stream == NULL) {
        (void)close(duplicate);
        return 0;
    }
    /* dup(2) shares the open-file-description offset with the caller.  Cache
       writers therefore leave a retained descriptor at EOF; every native
       consumer must establish its own logical starting position explicitly. */
    if (fseek(*stream, 0, SEEK_SET) != 0) {
        (void)fclose(*stream);
        *stream = NULL;
        return 0;
    }
    return 1;
}

static const char *package_checksum(Solvable *item, Id *checksum_type) {
    const char *checksum = solvable_lookup_checksum(item, SOLVABLE_CHECKSUM,
                                                    checksum_type);
    if (checksum == NULL)
        checksum = solvable_lookup_checksum(item, SOLVABLE_PKGID,
                                            checksum_type);
    return checksum;
}
#endif

dnfast_status dnfast_solver_add_repo_solv(
    dnfast_context *context, const dnfast_repo_input *input, int retained_fd,
    const uint8_t *expected_userdata, size_t expected_userdata_size,
    dnfast_error *error) {
    dnfast_status status = owner_check(context, error);
    if (status != DNFAST_STATUS_OK) return status;
    if (input == NULL || input->abi_version != DNFAST_NATIVE_ABI_VERSION ||
        input->id == NULL || input->installed > 1 || expected_userdata == NULL ||
        expected_userdata_size == 0 || expected_userdata_size > 4096)
        return dnfast_set_error(error, DNFAST_STATUS_INVALID_ARGUMENT,
                                "solver-cache", NULL, "invalid solv cache input");
    status = dnfast_callback_check(&context->callbacks, error);
    if (status != DNFAST_STATUS_OK) return status;
#ifdef DNFAST_NATIVE_REAL
    struct stat before;
    if (retained_fd < 0 || fstat(retained_fd, &before) != 0 ||
        !S_ISREG(before.st_mode) || before.st_size <= 0 ||
        (uintmax_t)before.st_size > SIZE_MAX)
        return dnfast_set_error(error, DNFAST_STATUS_NATIVE_FAILURE,
                                "solver-cache", "fstat", "solv cache open failed");
    size_t mapped_size = (size_t)before.st_size;
    void *mapping = mmap(NULL, mapped_size, PROT_READ, MAP_PRIVATE, retained_fd, 0);
    if (mapping == MAP_FAILED)
        return dnfast_set_error(error, DNFAST_STATUS_NATIVE_FAILURE,
                                "solver-cache", "mmap", "solv cache map failed");
    if (getenv("DNFAST_NATIVE_TRACE") != NULL)
        fprintf(stderr, "dnfast_native_trace solv_cache_input=mmap bytes=%zu\n",
                mapped_size);
    FILE *stream = fmemopen(mapping, mapped_size, "rb");
    if (stream == NULL) {
        (void)munmap(mapping, mapped_size);
        return dnfast_set_error(error, DNFAST_STATUS_NATIVE_FAILURE,
                                "solver-cache", "fmemopen", "solv cache stream failed");
    }
    int metadata_fds[3] = {retained_fd, -1, -1};
    status = dnfast_limits_before_repo(context, metadata_fds, 1, error);
    unsigned char *userdata = NULL;
    int userdata_size = 0;
    if (status == DNFAST_STATUS_OK &&
        (solv_read_userdata(stream, &userdata, &userdata_size) != 0 ||
         userdata_size < 0 || (size_t)userdata_size != expected_userdata_size ||
         userdata == NULL ||
         memcmp(userdata, expected_userdata, expected_userdata_size) != 0))
        status = dnfast_set_error(error, DNFAST_STATUS_NATIVE_FAILURE,
                                  "solver-cache", "solv_read_userdata",
                                  "solv cache binding differs");
    solv_free(userdata);
    if (status == DNFAST_STATUS_OK && fseek(stream, 0, SEEK_SET) != 0)
        status = dnfast_set_error(error, DNFAST_STATUS_NATIVE_FAILURE,
                                  "solver-cache", "fseek", "solv cache rewind failed");
    Repo *repo = NULL;
    if (status == DNFAST_STATUS_OK) {
        repo = repo_create(context->pool, input->id);
        if (repo == NULL || repo_add_solv(repo, stream, SOLV_ADD_NO_STUBS) != 0)
            status = dnfast_set_error(error, DNFAST_STATUS_NATIVE_FAILURE,
                                      "libsolv", "repo_add_solv",
                                      "solv cache load failed");
    }
    struct stat after;
    if (status == DNFAST_STATUS_OK &&
        (fstat(retained_fd, &after) != 0 || before.st_dev != after.st_dev ||
         before.st_ino != after.st_ino || before.st_size != after.st_size))
        status = dnfast_set_error(error, DNFAST_STATUS_NATIVE_FAILURE,
                                  "solver-cache", "fstat",
                                  "solv cache changed during load");
    if (status == DNFAST_STATUS_OK)
        status = dnfast_limits_accept_validated_repo(
            context, repo, (uint64_t)before.st_size, error);
    if (fclose(stream) != 0 && status == DNFAST_STATUS_OK)
        status = dnfast_set_error(error, DNFAST_STATUS_NATIVE_FAILURE,
                                  "solver-cache", "fclose",
                                  "solv cache close failed");
    if (munmap(mapping, mapped_size) != 0 && status == DNFAST_STATUS_OK)
        status = dnfast_set_error(error, DNFAST_STATUS_NATIVE_FAILURE,
                                  "solver-cache", "munmap",
                                  "solv cache unmap failed");
    if (status != DNFAST_STATUS_OK) {
        if (repo != NULL) repo_free(repo, 1);
        return status;
    }
    repo->priority = input->installed ? INT_MIN : -input->priority;
    repo->subpriority = input->installed ? 0 : -input->cost;
    repo_internalize(repo);
    if (input->installed) {
        pool_set_rootdir(context->pool, "/");
        pool_set_installed(context->pool, repo);
    }
    return DNFAST_STATUS_OK;
#else
    (void)input; (void)retained_fd; (void)expected_userdata;
    (void)expected_userdata_size;
    return dnfast_set_error(error, DNFAST_STATUS_UNSUPPORTED_ABI,
                            "solv", "repo_add_solv",
                            "real native build disabled");
#endif
}

dnfast_status dnfast_solver_write_repo_solv(
    dnfast_context *context, const char *repository_id, int retained_fd,
    const uint8_t *userdata, size_t userdata_size, dnfast_error *error) {
    dnfast_status status = owner_check(context, error);
    if (status != DNFAST_STATUS_OK) return status;
    if (repository_id == NULL || userdata == NULL || userdata_size == 0 ||
        userdata_size > 4096 || userdata_size > INT32_MAX)
        return dnfast_set_error(error, DNFAST_STATUS_INVALID_ARGUMENT,
                                "solver-cache", NULL, "invalid solv cache output");
#ifdef DNFAST_NATIVE_REAL
    Repo *repo = find_repo(context, repository_id);
    if (repo == NULL)
        return dnfast_set_error(error, DNFAST_STATUS_INVALID_ARGUMENT,
                                "solver-cache", NULL, "repository was not loaded");
    FILE *stream = NULL;
    struct stat identity;
    if (!retained_stream(retained_fd, "r+b", &stream, &identity) ||
        ftruncate(fileno(stream), 0) != 0 || fseek(stream, 0, SEEK_SET) != 0) {
        if (stream != NULL) (void)fclose(stream);
        return dnfast_set_error(error, DNFAST_STATUS_NATIVE_FAILURE,
                                "solver-cache", "fdopen", "solv cache output failed");
    }
    Repowriter *writer = repowriter_create(repo);
    if (writer == NULL) status = DNFAST_STATUS_NATIVE_FAILURE;
    if (writer != NULL) {
        repowriter_set_userdata(writer, userdata, (int)userdata_size);
        /* The Rust cache publication boundary hashes and fsyncs the retained
           inode before linking it. Flushing stdio here is required for that
           reader; a second fsync would only serialize the same bytes twice. */
        if (repowriter_write(writer, stream) != 0 || fflush(stream) != 0)
            status = DNFAST_STATUS_NATIVE_FAILURE;
        repowriter_free(writer);
    }
    if (fclose(stream) != 0) status = DNFAST_STATUS_NATIVE_FAILURE;
    if (status != DNFAST_STATUS_OK)
        return dnfast_set_error(error, DNFAST_STATUS_NATIVE_FAILURE,
                                "libsolv", "repowriter_write",
                                "solv cache write failed");
    return DNFAST_STATUS_OK;
#else
    (void)repository_id; (void)retained_fd; (void)userdata;
    (void)userdata_size;
    return dnfast_set_error(error, DNFAST_STATUS_UNSUPPORTED_ABI,
                            "solv", "repowriter_write",
                            "real native build disabled");
#endif
}

dnfast_status dnfast_solver_extend_repo_filelists(
    dnfast_context *context, const char *repository_id, int retained_fd,
    dnfast_error *error) {
    dnfast_status status = owner_check(context, error);
    if (status != DNFAST_STATUS_OK) return status;
    if (repository_id == NULL)
        return dnfast_set_error(error, DNFAST_STATUS_INVALID_ARGUMENT,
                                "solver-cache", NULL,
                                "invalid filelists extension input");
#ifdef DNFAST_NATIVE_REAL
    Repo *repo = find_repo(context, repository_id);
    FILE *stream = NULL;
    struct stat before;
    if (repo == NULL || !retained_stream(retained_fd, "rb", &stream, &before) ||
        before.st_size <= 0) {
        if (stream != NULL) (void)fclose(stream);
        return dnfast_set_error(error, DNFAST_STATUS_NATIVE_FAILURE,
                                "solver-cache", "fdopen",
                                "filelists extension open failed");
    }
    int metadata_fds[3] = {retained_fd, -1, -1};
    status = dnfast_limits_before_repo(context, metadata_fds, 1, error);
    int before_repodata = repo->nrepodata;
    Id before_start = repo->start;
    Id before_end = repo->end;
    if (status == DNFAST_STATUS_OK &&
        repo_add_rpmmd(repo, stream, "FL", REPO_EXTEND_SOLVABLES) != 0)
        status = dnfast_set_error(error, DNFAST_STATUS_NATIVE_FAILURE,
                                  "libsolv", "repo_add_rpmmd",
                                  "filelists extension load failed");
    struct stat after;
    Repodata *extension = repo_last_repodata(repo);
    if (status == DNFAST_STATUS_OK &&
        (fstat(retained_fd, &after) != 0 || before.st_dev != after.st_dev ||
         before.st_ino != after.st_ino || before.st_size != after.st_size ||
         repo->start != before_start || repo->end != before_end ||
         repo->nrepodata != before_repodata + 1 || extension == NULL ||
         !repodata_has_keyname(extension, SOLVABLE_FILELIST)))
        status = dnfast_set_error(error, DNFAST_STATUS_NATIVE_FAILURE,
                                  "solver-cache", "filelists",
                                  "filelists extension changed repository identity");
    if (status == DNFAST_STATUS_OK)
        status = dnfast_limits_accept_extension(context,
                                                (uint64_t)before.st_size,
                                                error);
    if (fclose(stream) != 0 && status == DNFAST_STATUS_OK)
        status = dnfast_set_error(error, DNFAST_STATUS_NATIVE_FAILURE,
                                  "solver-cache", "fclose",
                                  "filelists extension close failed");
    return status;
#else
    (void)retained_fd;
    return dnfast_set_error(error, DNFAST_STATUS_UNSUPPORTED_ABI,
                            "solv", "repo_add_rpmmd",
                            "real native build disabled");
#endif
}

dnfast_status dnfast_solver_write_repo_solv_extension(
    dnfast_context *context, const char *repository_id, int retained_fd,
    const uint8_t *userdata, size_t userdata_size, dnfast_error *error) {
    dnfast_status status = owner_check(context, error);
    if (status != DNFAST_STATUS_OK) return status;
    if (repository_id == NULL || userdata == NULL || userdata_size == 0 ||
        userdata_size > 4096 || userdata_size > INT32_MAX)
        return dnfast_set_error(error, DNFAST_STATUS_INVALID_ARGUMENT,
                                "solver-cache", NULL,
                                "invalid solv extension output");
#ifdef DNFAST_NATIVE_REAL
    Repo *repo = find_repo(context, repository_id);
    Repodata *extension = repo == NULL ? NULL : repo_last_repodata(repo);
    if (extension == NULL ||
        !repodata_has_keyname(extension, SOLVABLE_FILELIST))
        return dnfast_set_error(error, DNFAST_STATUS_INVALID_ARGUMENT,
                                "solver-cache", NULL,
                                "filelists extension was not loaded");
    FILE *stream = NULL;
    struct stat identity;
    if (!retained_stream(retained_fd, "r+b", &stream, &identity) ||
        ftruncate(fileno(stream), 0) != 0 || fseek(stream, 0, SEEK_SET) != 0) {
        if (stream != NULL) (void)fclose(stream);
        return dnfast_set_error(error, DNFAST_STATUS_NATIVE_FAILURE,
                                "solver-cache", "fdopen",
                                "solv extension output failed");
    }
    Repowriter *writer = repowriter_create(repo);
    if (writer == NULL) status = DNFAST_STATUS_NATIVE_FAILURE;
    if (writer != NULL) {
        repowriter_set_userdata(writer, userdata, (int)userdata_size);
        repowriter_set_repodatarange(writer, extension->repodataid,
                                     extension->repodataid + 1);
        repowriter_set_flags(writer, REPOWRITER_NO_STORAGE_SOLVABLE);
        if (repowriter_write(writer, stream) != 0 || fflush(stream) != 0)
            status = DNFAST_STATUS_NATIVE_FAILURE;
        repowriter_free(writer);
    }
    if (fclose(stream) != 0) status = DNFAST_STATUS_NATIVE_FAILURE;
    if (status != DNFAST_STATUS_OK)
        return dnfast_set_error(error, DNFAST_STATUS_NATIVE_FAILURE,
                                "libsolv", "repowriter_write",
                                "solv extension write failed");
    return DNFAST_STATUS_OK;
#else
    (void)retained_fd; (void)userdata; (void)userdata_size;
    return dnfast_set_error(error, DNFAST_STATUS_UNSUPPORTED_ABI,
                            "solv", "repowriter_write",
                            "real native build disabled");
#endif
}

dnfast_status dnfast_solver_add_repo_solv_extension(
    dnfast_context *context, const char *repository_id, int retained_fd,
    const uint8_t *expected_userdata, size_t expected_userdata_size,
    dnfast_error *error) {
    dnfast_status status = owner_check(context, error);
    if (status != DNFAST_STATUS_OK) return status;
    if (repository_id == NULL || expected_userdata == NULL ||
        expected_userdata_size == 0 || expected_userdata_size > 4096)
        return dnfast_set_error(error, DNFAST_STATUS_INVALID_ARGUMENT,
                                "solver-cache", NULL,
                                "invalid solv extension input");
#ifdef DNFAST_NATIVE_REAL
    Repo *repo = find_repo(context, repository_id);
    FILE *stream = NULL;
    struct stat before;
    if (repo == NULL || !retained_stream(retained_fd, "rb", &stream, &before) ||
        before.st_size <= 0) {
        if (stream != NULL) (void)fclose(stream);
        return dnfast_set_error(error, DNFAST_STATUS_NATIVE_FAILURE,
                                "solver-cache", "fdopen",
                                "solv extension open failed");
    }
    int metadata_fds[3] = {retained_fd, -1, -1};
    status = dnfast_limits_before_repo(context, metadata_fds, 1, error);
    unsigned char *userdata = NULL;
    int userdata_size = 0;
    if (status == DNFAST_STATUS_OK &&
        (solv_read_userdata(stream, &userdata, &userdata_size) != 0 ||
         userdata_size < 0 || (size_t)userdata_size != expected_userdata_size ||
         userdata == NULL ||
         memcmp(userdata, expected_userdata, expected_userdata_size) != 0))
        status = dnfast_set_error(error, DNFAST_STATUS_NATIVE_FAILURE,
                                  "solver-cache", "solv_read_userdata",
                                  "solv extension binding differs");
    solv_free(userdata);
    if (status == DNFAST_STATUS_OK && fseek(stream, 0, SEEK_SET) != 0)
        status = dnfast_set_error(error, DNFAST_STATUS_NATIVE_FAILURE,
                                  "solver-cache", "fseek",
                                  "solv extension rewind failed");
    Id before_start = repo->start;
    Id before_end = repo->end;
    int before_repodata = repo->nrepodata;
    if (status == DNFAST_STATUS_OK &&
        repo_add_solv(repo, stream,
                      REPO_EXTEND_SOLVABLES | REPO_LOCALPOOL) != 0)
        status = dnfast_set_error(error, DNFAST_STATUS_NATIVE_FAILURE,
                                  "libsolv", "repo_add_solv",
                                  "solv extension load failed");
    struct stat after;
    Repodata *extension = repo_last_repodata(repo);
    if (status == DNFAST_STATUS_OK &&
        (fstat(retained_fd, &after) != 0 || before.st_dev != after.st_dev ||
         before.st_ino != after.st_ino || before.st_size != after.st_size ||
         repo->start != before_start || repo->end != before_end ||
         repo->nrepodata != before_repodata + 1 || extension == NULL ||
         !repodata_has_keyname(extension, SOLVABLE_FILELIST)))
        status = dnfast_set_error(error, DNFAST_STATUS_NATIVE_FAILURE,
                                  "solver-cache", "filelists",
                                  "solv extension changed repository identity");
    if (status == DNFAST_STATUS_OK)
        status = dnfast_limits_accept_extension(context,
                                                (uint64_t)before.st_size,
                                                error);
    if (fclose(stream) != 0 && status == DNFAST_STATUS_OK)
        status = dnfast_set_error(error, DNFAST_STATUS_NATIVE_FAILURE,
                                  "solver-cache", "fclose",
                                  "solv extension close failed");
    return status;
#else
    (void)retained_fd; (void)expected_userdata;
    (void)expected_userdata_size;
    return dnfast_set_error(error, DNFAST_STATUS_UNSUPPORTED_ABI,
                            "solv", "repo_add_solv",
                            "real native build disabled");
#endif
}

size_t dnfast_solver_repo_package_count(const dnfast_context *context,
                                        const char *repository_id) {
#ifdef DNFAST_NATIVE_REAL
    Repo *repo = find_repo(context, repository_id);
    return repo == NULL ? 0 : (size_t)(repo->end - repo->start);
#else
    (void)context; (void)repository_id;
    return 0;
#endif
}

#ifdef DNFAST_NATIVE_REAL
static int package_identity_matches(Pool *pool, Solvable *item,
                                    const char *identity) {
    const char *name = pool_id2str(pool, item->name);
    const char *evr = pool_id2str(pool, item->evr);
    const char *arch = pool_id2str(pool, item->arch);
    if (name == NULL || evr == NULL || arch == NULL || identity == NULL)
        return 0;
    size_t name_size = strlen(name);
    size_t evr_size = strlen(evr);
    size_t arch_size = strlen(arch);
    size_t identity_size = strlen(identity);
    size_t epoch_size = strchr(evr, ':') == NULL ? 2 : 0;
    size_t expected_size = name_size;
    if (expected_size > SIZE_MAX - evr_size) return 0;
    expected_size += evr_size;
    if (expected_size > SIZE_MAX - arch_size) return 0;
    expected_size += arch_size;
    if (expected_size > SIZE_MAX - epoch_size - 2) return 0;
    expected_size += epoch_size + 2;
    if (identity_size != expected_size)
        return 0;
    size_t offset = 0;
    if (memcmp(identity + offset, name, name_size) != 0) return 0;
    offset += name_size;
    if (identity[offset++] != '-') return 0;
    if (epoch_size != 0) {
        if (memcmp(identity + offset, "0:", 2) != 0) return 0;
        offset += 2;
    }
    if (memcmp(identity + offset, evr, evr_size) != 0) return 0;
    offset += evr_size;
    if (identity[offset++] != '.') return 0;
    return memcmp(identity + offset, arch, arch_size) == 0;
}
#endif

dnfast_status dnfast_solver_repo_package_find_identity(
    dnfast_context *context, const char *repository_id, const char *identity,
    size_t *ordinal, dnfast_error *error) {
    dnfast_status status = owner_check(context, error);
    if (status != DNFAST_STATUS_OK) return status;
#ifdef DNFAST_NATIVE_REAL
    Repo *repo = find_repo(context, repository_id);
    if (repo == NULL || identity == NULL || ordinal == NULL)
        return dnfast_set_error(error, DNFAST_STATUS_INVALID_ARGUMENT,
                                "solver-cache", NULL,
                                "package identity lookup is invalid");
    for (Id id = repo->start; id < repo->end; ++id) {
        Solvable *item = pool_id2solvable(context->pool, id);
        if (package_identity_matches(context->pool, item, identity)) {
            *ordinal = (size_t)(id - repo->start);
            return DNFAST_STATUS_OK;
        }
    }
    return dnfast_set_error(error, DNFAST_STATUS_NATIVE_FAILURE,
                            "solver-cache", "package_identity",
                            "package identity is absent from repository");
#else
    (void)repository_id; (void)identity; (void)ordinal;
    return dnfast_set_error(error, DNFAST_STATUS_UNSUPPORTED_ABI,
                            "solv", "package_identity",
                            "real native build disabled");
#endif
}

dnfast_status dnfast_solver_repo_package_next_name(
    dnfast_context *context, const char *repository_id, const char *name,
    size_t start_ordinal, size_t *ordinal, uint8_t *found,
    dnfast_error *error) {
    dnfast_status status = owner_check(context, error);
    if (status != DNFAST_STATUS_OK) return status;
#ifdef DNFAST_NATIVE_REAL
    Repo *repo = find_repo(context, repository_id);
    size_t count = repo == NULL ? 0 : (size_t)(repo->end - repo->start);
    if (repo == NULL || name == NULL || ordinal == NULL || found == NULL ||
        start_ordinal > count)
        return dnfast_set_error(error, DNFAST_STATUS_INVALID_ARGUMENT,
                                "solver-cache", NULL,
                                "package name lookup is invalid");
    for (size_t index = start_ordinal; index < count; ++index) {
        Solvable *item = pool_id2solvable(context->pool,
                                         repo->start + (Id)index);
        const char *candidate = pool_id2str(context->pool, item->name);
        if (candidate != NULL && strcmp(candidate, name) == 0) {
            *ordinal = index;
            *found = 1;
            return DNFAST_STATUS_OK;
        }
    }
    *ordinal = 0;
    *found = 0;
    return DNFAST_STATUS_OK;
#else
    (void)repository_id; (void)name; (void)start_ordinal;
    (void)ordinal; (void)found;
    return dnfast_set_error(error, DNFAST_STATUS_UNSUPPORTED_ABI,
                            "solv", "package_name",
                            "real native build disabled");
#endif
}

static dnfast_status repo_package_get(
    dnfast_context *context, const char *repository_id, size_t ordinal,
    dnfast_repo_package *package, uint8_t include_relations,
    dnfast_error *error) {
    dnfast_status status = owner_check(context, error);
    if (status != DNFAST_STATUS_OK) return status;
    if (package == NULL)
        return dnfast_set_error(error, DNFAST_STATUS_INVALID_ARGUMENT,
                                "solver-cache", NULL, "package output is null");
#ifdef DNFAST_NATIVE_REAL
    Repo *repo = find_repo(context, repository_id);
    if (repo == NULL || ordinal >= (size_t)(repo->end - repo->start))
        return dnfast_set_error(error, DNFAST_STATUS_INVALID_ARGUMENT,
                                "solver-cache", NULL, "package ordinal is invalid");
    Solvable *item = pool_id2solvable(context->pool, repo->start + (Id)ordinal);
    Id checksum_type = 0;
    const char *checksum = package_checksum(item, &checksum_type);
    const char *location = solvable_lookup_location(item, NULL);
    if (item->repo != repo || item->name == 0 || item->arch == 0 || item->evr == 0)
        return dnfast_set_error(error, DNFAST_STATUS_NATIVE_FAILURE,
                                "solver-cache", "package", "package identity is incomplete");
    if (checksum == NULL || checksum_type != REPOKEY_TYPE_SHA256)
        return dnfast_set_error(error, DNFAST_STATUS_NATIVE_FAILURE,
                                "solver-cache", "package", "package checksum is incomplete");
    if (location == NULL)
        return dnfast_set_error(error, DNFAST_STATUS_NATIVE_FAILURE,
                                "solver-cache", "package", "package location is incomplete");
    if (strlen(checksum) != 64 ||
        strlen(location) > DNFAST_MAX_PACKAGE_LOCATION_BYTES)
        return dnfast_set_error(error, DNFAST_STATUS_LIMIT_EXCEEDED,
                                "solver-cache", NULL,
                                "package evidence byte limit exceeded");
    memset(package, 0, sizeof(*package));
    package->name = pool_id2str(context->pool, item->name);
    package->arch = pool_id2str(context->pool, item->arch);
    package->evr = pool_id2str(context->pool, item->evr);
    package->vendor = item->vendor == 0 ? "" :
        pool_id2str(context->pool, item->vendor);
    package->package_size = solvable_lookup_num(item, SOLVABLE_DOWNLOADSIZE, 0);
    package->installed_size = solvable_lookup_num(item, SOLVABLE_INSTALLSIZE, 0);
    package->checksum_size = strlen(checksum);
    package->location_size = strlen(location);
    if (include_relations)
        for (uint8_t kind = 0; kind < 4; ++kind)
            if (!relation_stats(item, kind, &package->relation_counts[kind],
                                &package->relation_bytes[kind]))
                return dnfast_set_error(error, DNFAST_STATUS_NATIVE_FAILURE,
                                        "solver-cache", "pool_dep2str",
                                        "relation evidence is incomplete");
    return DNFAST_STATUS_OK;
#else
    (void)repository_id; (void)ordinal; (void)package;
    return dnfast_set_error(error, DNFAST_STATUS_UNSUPPORTED_ABI,
                            "solv", "repository_package",
                            "real native build disabled");
#endif
}

dnfast_status dnfast_solver_repo_package_get(
    dnfast_context *context, const char *repository_id, size_t ordinal,
    dnfast_repo_package *package, dnfast_error *error) {
    return repo_package_get(context, repository_id, ordinal, package, 1, error);
}

dnfast_status dnfast_solver_repo_package_catalog_get(
    dnfast_context *context, const char *repository_id, size_t ordinal,
    dnfast_repo_package *package, dnfast_error *error) {
    return repo_package_get(context, repository_id, ordinal, package, 0, error);
}

dnfast_status dnfast_solver_repo_package_payload(
    dnfast_context *context, const char *repository_id, size_t ordinal,
    uint8_t *output, size_t output_size, dnfast_error *error) {
    dnfast_status status = owner_check(context, error);
    if (status != DNFAST_STATUS_OK) return status;
#ifdef DNFAST_NATIVE_REAL
    Repo *repo = find_repo(context, repository_id);
    if (repo == NULL || ordinal >= (size_t)(repo->end - repo->start) ||
        (output_size != 0 && output == NULL))
        return dnfast_set_error(error, DNFAST_STATUS_INVALID_ARGUMENT,
                                "solver-cache", NULL, "package payload request is invalid");
    Solvable *item = pool_id2solvable(context->pool, repo->start + (Id)ordinal);
    Id checksum_type = 0;
    const char *checksum = package_checksum(item, &checksum_type);
    const char *location = solvable_lookup_location(item, NULL);
    size_t checksum_size = checksum == NULL ? 0 : strlen(checksum);
    size_t location_size = location == NULL ? 0 : strlen(location);
    if (checksum_type != REPOKEY_TYPE_SHA256 || checksum_size != 64 ||
        location_size > DNFAST_MAX_PACKAGE_LOCATION_BYTES ||
        location == NULL || SIZE_MAX - checksum_size < location_size ||
        checksum_size + location_size != output_size)
        return dnfast_set_error(error, DNFAST_STATUS_NATIVE_FAILURE,
                                "solver-cache", "package_payload",
                                "package payload changed during extraction");
    memcpy(output, checksum, checksum_size);
    memcpy(output + checksum_size, location, location_size);
    return DNFAST_STATUS_OK;
#else
    (void)repository_id; (void)ordinal; (void)output; (void)output_size;
    return dnfast_set_error(error, DNFAST_STATUS_UNSUPPORTED_ABI,
                            "solv", "repository_package_payload",
                            "real native build disabled");
#endif
}

dnfast_status dnfast_solver_repo_package_relations(
    dnfast_context *context, const char *repository_id, size_t ordinal,
    uint8_t kind, uint8_t *output, size_t output_size,
    dnfast_error *error) {
    dnfast_status status = owner_check(context, error);
    if (status != DNFAST_STATUS_OK) return status;
#ifdef DNFAST_NATIVE_REAL
    Repo *repo = find_repo(context, repository_id);
    if (repo == NULL || ordinal >= (size_t)(repo->end - repo->start) || kind >= 4 ||
        (output_size != 0 && output == NULL))
        return dnfast_set_error(error, DNFAST_STATUS_INVALID_ARGUMENT,
                                "solver-cache", NULL, "relation request is invalid");
    Solvable *item = pool_id2solvable(context->pool, repo->start + (Id)ordinal);
    Queue relations;
    queue_init(&relations);
    solvable_lookup_deparray(item, relation_key(kind), &relations, -1);
    size_t used = 0;
    for (int index = 0; index < relations.count; ++index) {
        const char *text = pool_dep2str(context->pool, relations.elements[index]);
        size_t length = text == NULL ? 0 : strlen(text) + 1;
        if (length == 0 || used > output_size || output_size - used < length) {
            queue_free(&relations);
            return dnfast_set_error(error, DNFAST_STATUS_NATIVE_FAILURE,
                                    "solver-cache", "pool_dep2str",
                                    "relation evidence changed during extraction");
        }
        memcpy(output + used, text, length);
        used += length;
    }
    queue_free(&relations);
    if (used != output_size)
        return dnfast_set_error(error, DNFAST_STATUS_NATIVE_FAILURE,
                                "solver-cache", "relations",
                                "relation size changed during extraction");
    return DNFAST_STATUS_OK;
#else
    (void)repository_id; (void)ordinal; (void)kind; (void)output; (void)output_size;
    return dnfast_set_error(error, DNFAST_STATUS_UNSUPPORTED_ABI,
                            "solv", "repository_relations",
                            "real native build disabled");
#endif
}

uint8_t dnfast_solver_has_provider(const dnfast_context *context,
                                   const char *capability) {
#ifdef DNFAST_NATIVE_REAL
    if (context == NULL || capability == NULL || context->pool->whatprovides == NULL)
        return 0;
    Pool *pool = context->pool;
    Id dependency = pool_str2id(pool, capability, 0);
    if (dependency == 0) return 0;
    Id provider, offset;
    FOR_PROVIDES(provider, offset, dependency) {
        (void)offset;
        Solvable *item = pool_id2solvable(pool, provider);
        if (item->repo != NULL && !item->repo->disabled) return 1;
    }
#else
    (void)context; (void)capability;
#endif
    return 0;
}
