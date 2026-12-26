/** Default Cache Storage bucket used by `@huggingface/transformers` v3. */
export const TRANSFORMERS_CACHE_BUCKET = 'transformers-cache';

/** Minimal Cache Storage interface needed for browser and test environments. */
export type CacheStorageLike = Pick<
  CacheStorage,
  'keys' | 'open' | 'delete'
>;

/** Summary of locally cached model weights in browser Cache Storage. */
export interface ModelCacheStatus {
  readonly supported: boolean;
  readonly cached: boolean;
  readonly entryCount: number;
  readonly totalBytes: number;
  readonly cacheNames: readonly string[];
}

/** Result of clearing transformers/model Cache Storage buckets. */
export interface ClearModelCacheResult {
  readonly supported: boolean;
  readonly cleared: boolean;
  readonly deletedBuckets: readonly string[];
}

/**
 * Returns true only for Cache Storage buckets owned by Transformers.js / local models.
 * Unrelated application caches are never inspected or deleted.
 */
export function isModelCacheBucket(bucketName: string): boolean {
  return (
    bucketName === TRANSFORMERS_CACHE_BUCKET ||
    /^transformers[-_]/i.test(bucketName)
  );
}

function resolveCacheStorage(
  cacheStorage?: CacheStorageLike | null,
): CacheStorageLike | null {
  if (cacheStorage !== undefined) {
    return cacheStorage;
  }
  const candidate = (globalThis as { caches?: CacheStorageLike }).caches;
  if (
    !candidate ||
    typeof candidate.keys !== 'function' ||
    typeof candidate.open !== 'function' ||
    typeof candidate.delete !== 'function'
  ) {
    return null;
  }
  return candidate;
}

/**
 * Inspects browser Cache Storage for cached model weights without fetching
 * any network resources or reading response bodies into memory.
 */
export async function getModelCacheStatus(
  cacheStorage?: CacheStorageLike | null,
): Promise<ModelCacheStatus> {
  const storage = resolveCacheStorage(cacheStorage);
  if (!storage) {
    return {
      supported: false,
      cached: false,
      entryCount: 0,
      totalBytes: 0,
      cacheNames: [],
    };
  }

  const allBuckets = await storage.keys();
  const modelBuckets = allBuckets.filter(isModelCacheBucket);

  let entryCount = 0;
  let totalBytes = 0;

  for (const bucketName of modelBuckets) {
    const cache = await storage.open(bucketName);
    const requests = await cache.keys();
    entryCount += requests.length;

    const sizes = await Promise.all(
      requests.map(async (request) => {
        const response = await cache.match(request);
        const rawLen = response?.headers?.get('content-length');
        if (!rawLen) {
          return 0;
        }
        const parsed = Number(rawLen);
        return Number.isFinite(parsed) && parsed > 0 ? parsed : 0;
      }),
    );

    for (const size of sizes) {
      totalBytes += size;
    }
  }

  return {
    supported: true,
    cached: entryCount > 0,
    entryCount,
    totalBytes,
    cacheNames: modelBuckets,
  };
}

/**
 * Deletes only Transformers.js / model Cache Storage buckets while leaving
 * all unrelated browser caches intact.
 */
export async function clearModelCache(
  cacheStorage?: CacheStorageLike | null,
): Promise<ClearModelCacheResult> {
  const storage = resolveCacheStorage(cacheStorage);
  if (!storage) {
    return {
      supported: false,
      cleared: false,
      deletedBuckets: [],
    };
  }

  const allBuckets = await storage.keys();
  const modelBuckets = allBuckets.filter(isModelCacheBucket);
  const deletedBuckets: string[] = [];

  for (const bucketName of modelBuckets) {
    const deleted = await storage.delete(bucketName);
    if (deleted) {
      deletedBuckets.push(bucketName);
    }
  }

  return {
    supported: true,
    cleared: deletedBuckets.length > 0,
    deletedBuckets,
  };
}
