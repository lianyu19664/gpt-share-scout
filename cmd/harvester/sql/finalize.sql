SELECT
  hostname,
  first(origin) AS origin,
  first(ct_evidence).log_url AS log_url,
  first(ct_evidence).entry_index AS entry_index,
  first(ct_evidence).not_before AS not_before,
  first(ct_evidence).not_after AS not_after
FROM read_json_auto('__SHARDS_GLOB__', union_by_name=true)
__BUCKET_FILTER__
GROUP BY hostname;
