SELECT CASE WHEN EXISTS (
  SELECT 1 FROM read_parquet('__PARQUET_PATH__')
  WHERE lower(apex) = lower('__APEX__')
) THEN 'true' ELSE 'false' END AS covered;
