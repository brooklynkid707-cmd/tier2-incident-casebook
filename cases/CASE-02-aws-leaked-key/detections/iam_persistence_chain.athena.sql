-- CASE-02 detection - IAM persistence chain in a short window.
-- Flags the CreateUser -> CreateAccessKey -> AttachUserPolicy(AdministratorAccess)
-- sequence performed by one principal within 15 minutes. Run over a CloudTrail
-- table in Athena (partitioned by day). Written from the CASE-02 lesson that we
-- had no detection for an attacker minting their own admin credentials.
--
-- Required fields: eventtime, eventname, useridentity.arn, sourceipaddress,
-- requestparameters, awsregion.
WITH iam AS (
  SELECT
    from_iso8601_timestamp(eventtime)        AS ts,
    eventname,
    useridentity.arn                          AS principal,
    sourceipaddress                           AS src_ip,
    json_extract_scalar(requestparameters, '$.userName')  AS target_user,
    json_extract_scalar(requestparameters, '$.policyArn') AS policy_arn
  FROM cloudtrail_logs
  WHERE eventsource = 'iam.amazonaws.com'
    AND eventname IN ('CreateUser', 'CreateAccessKey', 'AttachUserPolicy')
)
SELECT
  c.principal,
  c.src_ip,
  c.target_user,
  c.ts                AS created_user_at,
  k.ts                AS created_key_at,
  a.ts                AS attached_admin_at
FROM iam c
JOIN iam k
  ON  k.eventname = 'CreateAccessKey'
  AND k.target_user = c.target_user
  AND k.ts BETWEEN c.ts AND c.ts + INTERVAL '15' MINUTE
JOIN iam a
  ON  a.eventname = 'AttachUserPolicy'
  AND a.target_user = c.target_user
  AND a.policy_arn LIKE '%AdministratorAccess'
  AND a.ts BETWEEN c.ts AND c.ts + INTERVAL '15' MINUTE
WHERE c.eventname = 'CreateUser';
