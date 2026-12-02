-- Mirrors OwaspRiskRating, which rejects factor values outside the methodology's options.
WITH vector_factors AS (
  SELECT "ID" AS analysis_id
       , CAST(STRING_TO_ARRAY(REGEXP_REPLACE("OWASPVECTOR", '[A-Z]+:', '', 'g'), '/') AS NUMERIC[]) AS factors
    FROM "ANALYSIS"
   WHERE "OWASPVECTOR" ~ '^SL:[13569]/M:[149]/O:[0479]/S:[24569]/ED:[1379]/EE:[1359]/A:[1469]/ID:[1389]/LC:[2679]/LI:[13579]/LAV:[1579]/LAC:[179]/FD:[1379]/RD:[1459]/NC:[257]/PV:[3579]$'
)
UPDATE "ANALYSIS" AS a
   SET "OWASPRRLIKELIHOODSCORE" = (SELECT TRIM_SCALE(AVG(factor)) FROM UNNEST(vf.factors[1:8]) AS factor)
     , "OWASPRRTECHNICALIMPACTSCORE" = (SELECT TRIM_SCALE(AVG(factor)) FROM UNNEST(vf.factors[9:12]) AS factor)
     , "OWASPRRBUSINESSIMPACTSCORE" = (SELECT TRIM_SCALE(AVG(factor)) FROM UNNEST(vf.factors[13:16]) AS factor)
  FROM vector_factors AS vf
 WHERE a."ID" = vf.analysis_id;
