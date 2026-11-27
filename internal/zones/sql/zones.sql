COPY (
  WITH records AS (
    SELECT
      lower(trim(apex)) AS apex,
      NULLIF(lower(trim(ns_host)), '') AS ns_host,
      lower(trim(covered_tld)) AS covered_tld,
      lower(trim(zone_tld)) AS zone_tld
    FROM read_csv_auto(__RECORDS_PATH__, HEADER = TRUE, ALL_VARCHAR = TRUE)
  ),
  covered_tlds AS (
    SELECT DISTINCT covered_tld
    FROM records
    WHERE apex = '' AND covered_tld IS NOT NULL AND covered_tld <> ''
  ),
  allowed AS (
    SELECT DISTINCT record.apex,
      CASE WHEN record.zone_tld IN (SELECT covered_tld FROM covered_tlds)
           THEN record.zone_tld ELSE NULL END AS covered_tld
    FROM records AS record
    WHERE record.apex IS NOT NULL AND record.apex <> ''
      AND NOT EXISTS (
      SELECT 1
      FROM records AS nameserver
      WHERE nameserver.apex = record.apex
        AND nameserver.ns_host IS NOT NULL
        AND regexp_matches(
          nameserver.ns_host,
          '(^|[.])(sedoparking[.]com|bodis[.]com|dan[.]com|afternic[.]com|hugedomains[.]com|parkingcrew[.]net|dropcatch[.]com|suspended-domain[.]com|above[.]com|uniregistrymarket[.]link|eftydns[.]com|undeveloped[.]com|sav[.]com|squadhelp[.]com|atom[.]com|brandbucket[.]com|porkbun[.]com|parklogic[.]com|rookdns[.]com|ztomy[.]com|voodoo[.]com|cashparking[.]com|domaincontrol[.]com|fabulous[.]com|namebrightdns[.]com|snapnames[.]com|namejet[.]com|dynadot[.]com|parked[.]com|sedo[.]com)$'
        )
    )
  )
  SELECT apex, covered_tld, covered_tld AS covered_tlds
  FROM allowed
) TO __OUTPUT_PATH__ (FORMAT PARQUET, COMPRESSION ZSTD);
