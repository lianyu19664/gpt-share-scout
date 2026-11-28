WITH
candidate_rows AS (
    SELECT
        CAST(seq AS BIGINT) AS seq,
        lower(trim(hostname)) AS hostname,
        lower(trim(etld_plus_one)) AS etld_plus_one,
        lower(trim(COALESCE(NULLIF(public_suffix, ''), regexp_extract(lower(trim(etld_plus_one)), '([^.]+)$', 1)))) AS public_suffix,
        origin,
        ct_evidence
    FROM read_json_auto('__CANDIDATE_PATH__', format = 'newline_delimited', union_by_name = true)
),
deduped AS (
    SELECT seq, hostname, etld_plus_one, public_suffix, origin, ct_evidence
    FROM (
        SELECT
            seq,
            hostname,
            etld_plus_one,
            public_suffix,
            origin,
            ct_evidence,
            row_number() OVER (PARTITION BY input.hostname ORDER BY input.seq) AS hostname_rank
        FROM candidate_rows AS input
    )
    WHERE hostname_rank = 1
),
zone_rows AS (
    SELECT lower(trim(apex)) AS apex, lower(trim(covered_tld)) AS covered_tld
    FROM read_parquet('__PARQUET_PATH__')
),
covered_tlds AS (
    SELECT DISTINCT covered_tld
    FROM zone_rows
    WHERE covered_tld IS NOT NULL AND covered_tld <> ''
),
classified AS (
    SELECT
        c.*,
        EXISTS (SELECT 1 FROM covered_tlds t WHERE t.covered_tld = c.public_suffix) AS tld_covered,
        EXISTS (SELECT 1 FROM zone_rows z WHERE z.apex = c.etld_plus_one) AS apex_covered
    FROM deduped c
),
ranked AS (
    SELECT
        *,
        row_number() OVER (PARTITION BY classified.etld_plus_one ORDER BY classified.seq) AS uncovered_rank
    FROM classified
)
SELECT
    hostname,
    etld_plus_one,
    origin,
    ct_evidence.log_url AS log_url,
    ct_evidence.entry_index AS entry_index,
    ct_evidence.sct_timestamp AS sct_timestamp,
    ct_evidence.not_before AS not_before,
    ct_evidence.not_after AS not_after
FROM ranked
WHERE (tld_covered AND apex_covered)
   OR (NOT tld_covered AND uncovered_rank <= 20)
ORDER BY hostname
