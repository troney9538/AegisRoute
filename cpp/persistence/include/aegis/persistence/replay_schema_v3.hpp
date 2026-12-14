#pragma once

#include <string_view>

namespace aegis::persistence {

// V3 trusted reporter credential lifecycle schema.
// Apply only through an explicit, validated V2-to-V3 migration.
// Does not provide independent database rollback resistance.
// Credential-management authorization remains a separate requirement.
inline constexpr std::string_view replay_schema_v3_migration = R"SQL(
CREATE TABLE trusted_reporter_credential_history (
    reporter_id TEXT NOT NULL
        CHECK (
            length(reporter_id) > 0
            AND instr(reporter_id, char(0)) = 0
        ),

    credential_version BLOB NOT NULL
        CHECK (
            typeof(credential_version) = 'blob'
            AND length(credential_version) = 8
            AND credential_version != X'0000000000000000'
        ),

    not_before_ms INTEGER NOT NULL
        CHECK (not_before_ms > 0),

    not_after_ms INTEGER NOT NULL,

    ed25519_public_key BLOB NOT NULL
        CHECK (
            typeof(ed25519_public_key) = 'blob'
            AND length(ed25519_public_key) = 32
            AND ed25519_public_key != zeroblob(32)
        ),

    ml_dsa_65_public_key BLOB NOT NULL
        CHECK (
            typeof(ml_dsa_65_public_key) = 'blob'
            AND length(ml_dsa_65_public_key) = 1952
            AND ml_dsa_65_public_key != zeroblob(1952)
        ),

    PRIMARY KEY (reporter_id, credential_version),

    CHECK (not_after_ms > not_before_ms)
) WITHOUT ROWID;

CREATE TABLE trusted_reporter_credential_relays (
    reporter_id TEXT NOT NULL,
    credential_version BLOB NOT NULL,
    relay_id TEXT NOT NULL
        CHECK (
            length(relay_id) > 0
            AND instr(relay_id, char(0)) = 0
        ),

    PRIMARY KEY (
        reporter_id,
        credential_version,
        relay_id
    ),

    FOREIGN KEY (
        reporter_id,
        credential_version
    ) REFERENCES trusted_reporter_credential_history (
        reporter_id,
        credential_version
    ) ON DELETE RESTRICT
) WITHOUT ROWID;

CREATE TABLE trusted_reporter_identity_state (
    reporter_id TEXT PRIMARY KEY NOT NULL
        CHECK (
            length(reporter_id) > 0
            AND instr(reporter_id, char(0)) = 0
        ),

    current_version BLOB NOT NULL
        CHECK (
            typeof(current_version) = 'blob'
            AND length(current_version) = 8
        ),

    revoked_at_ms INTEGER
        CHECK (
            revoked_at_ms IS NULL
            OR revoked_at_ms > 0
        ),

    FOREIGN KEY (
        reporter_id,
        current_version
    ) REFERENCES trusted_reporter_credential_history (
        reporter_id,
        credential_version
    ) ON DELETE RESTRICT
) WITHOUT ROWID;

CREATE TRIGGER trusted_reporter_history_no_update
BEFORE UPDATE ON trusted_reporter_credential_history
BEGIN
    SELECT RAISE(ABORT, 'immutable credential history');
END;

CREATE TRIGGER trusted_reporter_history_no_delete
BEFORE DELETE ON trusted_reporter_credential_history
BEGIN
    SELECT RAISE(ABORT, 'immutable credential history');
END;

CREATE TRIGGER trusted_reporter_relays_no_update
BEFORE UPDATE ON trusted_reporter_credential_relays
BEGIN
    SELECT RAISE(ABORT, 'immutable credential relay scope');
END;

CREATE TRIGGER trusted_reporter_relays_no_delete
BEFORE DELETE ON trusted_reporter_credential_relays
BEGIN
    SELECT RAISE(ABORT, 'immutable credential relay scope');
END;

CREATE TRIGGER trusted_reporter_revocation_no_clear
BEFORE UPDATE OF revoked_at_ms
ON trusted_reporter_identity_state
WHEN OLD.revoked_at_ms IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'permanent reporter revocation');
END;


-- Require a populated relay scope before initial activation.
CREATE TRIGGER trusted_reporter_initial_scope
BEFORE INSERT ON trusted_reporter_identity_state
WHEN NOT EXISTS (
    SELECT 1
    FROM trusted_reporter_credential_relays
    WHERE reporter_id = NEW.reporter_id
      AND credential_version = NEW.current_version
)
BEGIN
    SELECT RAISE(ABORT, 'credential requires relay scope');
END;

-- Versions must increase, and revoked identities cannot rotate.
CREATE TRIGGER trusted_reporter_rotation_guard
BEFORE UPDATE OF current_version
ON trusted_reporter_identity_state
WHEN OLD.revoked_at_ms IS NOT NULL
  OR NEW.current_version <= OLD.current_version
  OR NOT EXISTS (
      SELECT 1
      FROM trusted_reporter_credential_relays
      WHERE reporter_id = NEW.reporter_id
        AND credential_version = NEW.current_version
  )
BEGIN
    SELECT RAISE(ABORT, 'invalid credential rotation');
END;

-- Identity state must never disappear.
CREATE TRIGGER trusted_reporter_identity_no_delete
BEFORE DELETE ON trusted_reporter_identity_state
BEGIN
    SELECT RAISE(ABORT, 'identity state cannot be deleted');
END;

-- Identity names are permanent.
CREATE TRIGGER trusted_reporter_identity_no_rename
BEFORE UPDATE OF reporter_id
ON trusted_reporter_identity_state
BEGIN
    SELECT RAISE(ABORT, 'identity cannot be renamed');
END;

-- A revoked identity cannot receive additional relay scopes.
-- Active credential scopes cannot be expanded.
CREATE TRIGGER trusted_reporter_relay_insert_guard
BEFORE INSERT ON trusted_reporter_credential_relays
WHEN EXISTS (
    SELECT 1
    FROM trusted_reporter_identity_state
    WHERE reporter_id = NEW.reporter_id
      AND (
          revoked_at_ms IS NOT NULL
          OR current_version = NEW.credential_version
      )
)
BEGIN
    SELECT RAISE(ABORT, 'relay scope cannot be expanded');
END;

-- Reject attempts to change an identity and version together
-- while bypassing the current-version trigger.
CREATE TRIGGER trusted_reporter_identity_update_guard
BEFORE UPDATE ON trusted_reporter_identity_state
WHEN NEW.reporter_id != OLD.reporter_id
  OR (
      NEW.current_version != OLD.current_version
      AND (
          OLD.revoked_at_ms IS NOT NULL
          OR NEW.current_version <= OLD.current_version
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'invalid identity state transition');
END;


-- Never issue another credential to a revoked identity.
-- Also prevent insertion of an older or equal version
-- once an identity has an active credential.
CREATE TRIGGER trusted_reporter_history_insert_guard
BEFORE INSERT ON trusted_reporter_credential_history
WHEN EXISTS (
    SELECT 1
    FROM trusted_reporter_identity_state
    WHERE reporter_id = NEW.reporter_id
      AND (
          revoked_at_ms IS NOT NULL
          OR NEW.credential_version <= current_version
      )
)
BEGIN
    SELECT RAISE(
        ABORT,
        'credential issuance violates identity lifecycle'
    );
END;

-- Rotation and revocation must be separate operations.
CREATE TRIGGER trusted_reporter_separate_rotation_revocation
BEFORE UPDATE ON trusted_reporter_identity_state
WHEN NEW.current_version != OLD.current_version
 AND NEW.revoked_at_ms IS NOT OLD.revoked_at_ms
BEGIN
    SELECT RAISE(
        ABORT,
        'rotation and revocation must be separate'
    );
END;


-- Versions are encoded as unsigned 64-bit big-endian BLOBs.
-- Lexicographic ordering therefore matches numeric ordering.
CREATE TRIGGER trusted_reporter_strict_issuance_order
BEFORE INSERT ON trusted_reporter_credential_history
WHEN EXISTS (
    SELECT 1
    FROM trusted_reporter_credential_history
    WHERE reporter_id = NEW.reporter_id
      AND credential_version >= NEW.credential_version
)
BEGIN
    SELECT RAISE(
        ABORT,
        'credential version must exceed all issued versions'
    );
END;

-- Identity creation and revocation are separate operations.
CREATE TRIGGER trusted_reporter_initial_unrevoked
BEFORE INSERT ON trusted_reporter_identity_state
WHEN NEW.revoked_at_ms IS NOT NULL
BEGIN
    SELECT RAISE(
        ABORT,
        'initial identity state must be unrevoked'
    );
END;


-- Only a strictly future credential version may
-- acquire relay scopes once an identity exists.
--
-- The initial credential must be scoped before
-- identity activation.
--
-- This also seals every superseded version because
-- current_version is monotonically increasing.
CREATE TRIGGER trusted_reporter_historical_scope_seal
BEFORE INSERT ON trusted_reporter_credential_relays
WHEN EXISTS (
    SELECT 1
    FROM trusted_reporter_identity_state
    WHERE reporter_id = NEW.reporter_id
      AND NEW.credential_version <= current_version
)
BEGIN
    SELECT RAISE(
        ABORT,
        'active and historical credential scopes are sealed'
    );
END;

)SQL";

} // namespace aegis::persistence
