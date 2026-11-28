SELECT
  hostname,
  first(origin) AS origin,
  first(log_url) AS log_url,
  first(entry_index) AS entry_index,
  first(sct_timestamp) AS sct_timestamp,
  first(not_before) AS not_before,
  first(not_after) AS not_after
FROM read_parquet('__SHARDS_GLOB__', union_by_name=true)
__BUCKET_FILTER__
GROUP BY hostname;
