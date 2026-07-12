-- CyberCoPilot Snowflake Schema Initialization
-- Run this script once to set up the database structure

-- Create database and schema
CREATE DATABASE IF NOT EXISTS CYBERCOPILOT_DB;
USE DATABASE CYBERCOPILOT_DB;
CREATE SCHEMA IF NOT EXISTS SOC;
USE SCHEMA SOC;

-- ============================================================
-- RAW LOGS TABLE
-- ============================================================
CREATE TABLE IF NOT EXISTS RAW_LOGS (
    LOG_ID          VARCHAR(64)     NOT NULL DEFAULT UUID_STRING(),
    INGESTED_AT     TIMESTAMP_TZ    NOT NULL DEFAULT CURRENT_TIMESTAMP(),
    TIMESTAMP       TIMESTAMP_TZ    NOT NULL,
    SOURCE_IP       VARCHAR(45),
    DEST_IP         VARCHAR(45),
    SOURCE_PORT     INTEGER,
    DEST_PORT       INTEGER,
    PROTOCOL        VARCHAR(10),
    BYTES_SENT      INTEGER,
    ACTION          VARCHAR(20),
    LOG_TYPE        VARCHAR(20),
    USERNAME        VARCHAR(100),
    RAW_MESSAGE     VARCHAR(2000),
    PRIMARY KEY (LOG_ID)
);

-- ============================================================
-- THREAT ALERTS TABLE
-- ============================================================
CREATE TABLE IF NOT EXISTS THREAT_ALERTS (
    ALERT_ID            VARCHAR(64)     NOT NULL DEFAULT UUID_STRING(),
    DETECTED_AT         TIMESTAMP_TZ    NOT NULL DEFAULT CURRENT_TIMESTAMP(),
    THREAT_TYPE         VARCHAR(50),
    SEVERITY            VARCHAR(10),
    SOURCE_IP           VARCHAR(45),
    TARGET              VARCHAR(200),
    RELATED_LOG_IDS     VARIANT,
    AI_EXPLANATION      VARCHAR(4000),
    RECOMMENDED_ACTION  VARCHAR(1000),
    STATUS              VARCHAR(20)     DEFAULT 'OPEN',
    ANALYST_ID          VARCHAR(100),
    CREATED_AT          TIMESTAMP_TZ    DEFAULT CURRENT_TIMESTAMP(),
    UPDATED_AT          TIMESTAMP_TZ    DEFAULT CURRENT_TIMESTAMP(),
    PRIMARY KEY (ALERT_ID)
);

-- ============================================================
-- INCIDENT REPORTS TABLE
-- ============================================================
CREATE TABLE IF NOT EXISTS INCIDENT_REPORTS (
    REPORT_ID       VARCHAR(64)     NOT NULL DEFAULT UUID_STRING(),
    ALERT_ID        VARCHAR(64),
    GENERATED_AT    TIMESTAMP_TZ    NOT NULL DEFAULT CURRENT_TIMESTAMP(),
    TITLE           VARCHAR(200),
    SUMMARY         VARCHAR(4000),
    TIMELINE        VARIANT,
    IMPACT_SCORE    FLOAT,
    ANALYST_NOTES   VARCHAR(2000),
    RESOLUTION      VARCHAR(1000),
    PRIMARY KEY (REPORT_ID)
);

-- ============================================================
-- IP REPUTATION TABLE
-- ============================================================
CREATE TABLE IF NOT EXISTS IP_REPUTATION (
    IP_ADDRESS      VARCHAR(45)     NOT NULL,
    REPUTATION      VARCHAR(20),
    THREAT_CATEGORY VARCHAR(50),
    FIRST_SEEN      TIMESTAMP_TZ,
    LAST_SEEN       TIMESTAMP_TZ,
    OCCURRENCE_COUNT INTEGER        DEFAULT 1,
    SOURCE          VARCHAR(100),
    PRIMARY KEY (IP_ADDRESS)
);

-- ============================================================
-- VIEWS
-- ============================================================

CREATE OR REPLACE VIEW ACTIVE_THREATS AS
SELECT
    ALERT_ID,
    DETECTED_AT,
    THREAT_TYPE,
    SEVERITY,
    SOURCE_IP,
    TARGET,
    AI_EXPLANATION,
    RECOMMENDED_ACTION,
    STATUS,
    DATEDIFF('minute', DETECTED_AT, CURRENT_TIMESTAMP()) AS MINUTES_OPEN
FROM THREAT_ALERTS
WHERE STATUS != 'RESOLVED'
ORDER BY
    CASE SEVERITY
        WHEN 'CRITICAL' THEN 1
        WHEN 'HIGH' THEN 2
        WHEN 'MEDIUM' THEN 3
        WHEN 'LOW' THEN 4
    END,
    DETECTED_AT DESC;

CREATE OR REPLACE VIEW BRUTE_FORCE_CANDIDATES AS
SELECT
    SOURCE_IP,
    USERNAME,
    COUNT(*) AS FAILED_ATTEMPTS,
    MIN(TIMESTAMP) AS FIRST_ATTEMPT,
    MAX(TIMESTAMP) AS LAST_ATTEMPT,
    DATEDIFF('minute', MIN(TIMESTAMP), MAX(TIMESTAMP)) AS DURATION_MINUTES
FROM RAW_LOGS
WHERE
    LOG_TYPE = 'auth'
    AND ACTION = 'DENY'
    AND TIMESTAMP >= DATEADD('hour', -1, CURRENT_TIMESTAMP())
GROUP BY SOURCE_IP, USERNAME
HAVING COUNT(*) >= 10
ORDER BY FAILED_ATTEMPTS DESC;

CREATE OR REPLACE VIEW RECENT_ACTIVITY_24H AS
SELECT
    DATE_TRUNC('hour', TIMESTAMP) AS HOUR,
    LOG_TYPE,
    ACTION,
    COUNT(*) AS EVENT_COUNT,
    COUNT(DISTINCT SOURCE_IP) AS UNIQUE_IPS
FROM RAW_LOGS
WHERE TIMESTAMP >= DATEADD('hour', -24, CURRENT_TIMESTAMP())
GROUP BY 1, 2, 3
ORDER BY 1 DESC;

-- ============================================================
-- STORED PROCEDURE: Brute Force Detection
-- ============================================================
CREATE OR REPLACE PROCEDURE DETECT_BRUTE_FORCE()
RETURNS VARCHAR
LANGUAGE SQL
AS
$$
BEGIN
    INSERT INTO THREAT_ALERTS (
        THREAT_TYPE, SEVERITY, SOURCE_IP, TARGET,
        RELATED_LOG_IDS, AI_EXPLANATION, RECOMMENDED_ACTION
    )
    SELECT
        'brute_force',
        CASE
            WHEN FAILED_ATTEMPTS >= 100 THEN 'CRITICAL'
            WHEN FAILED_ATTEMPTS >= 50  THEN 'HIGH'
            WHEN FAILED_ATTEMPTS >= 20  THEN 'MEDIUM'
            ELSE 'LOW'
        END,
        SOURCE_IP,
        COALESCE(USERNAME, 'unknown'),
        ARRAY_CONSTRUCT(SOURCE_IP),
        'Brute force detected: ' || FAILED_ATTEMPTS ||
            ' failed logins from ' || SOURCE_IP ||
            ' in ' || DURATION_MINUTES || ' minutes.',
        'Block IP ' || SOURCE_IP || ' at firewall. Lock account: ' ||
            COALESCE(USERNAME, 'unknown') || '. Check lateral movement.'
    FROM BRUTE_FORCE_CANDIDATES
    WHERE SOURCE_IP NOT IN (
        SELECT SOURCE_IP FROM THREAT_ALERTS
        WHERE THREAT_TYPE = 'brute_force'
        AND DETECTED_AT >= DATEADD('hour', -1, CURRENT_TIMESTAMP())
    );
    RETURN 'Brute force detection complete';
END;
$$;
