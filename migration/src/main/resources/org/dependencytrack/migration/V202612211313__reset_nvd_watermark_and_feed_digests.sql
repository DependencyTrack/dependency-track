DELETE
  FROM "EXTENSION_KV_STORE"
 WHERE "EXTENSION_POINT" = 'vuln-data-source'
   AND "EXTENSION" = 'nvd'
   AND ("KEY" = 'watermark' OR "KEY" LIKE 'feed-digest:%');
