-- Greenfield DEV26 extension, NOT an existing staging migration.
-- Directory records must be maintained by a separately authorized trusted identity lane.
CREATE TABLE directory_identity(issuer TEXT NOT NULL, subject TEXT NOT NULL, eligible INTEGER NOT NULL CHECK(eligible IN(0,1)), PRIMARY KEY(issuer,subject));
-- Command and audit are one immutable row; target identity is private database metadata,
-- not returned by the audit reader. No raw invitation or authentication tokens.
CREATE TABLE admin_event(
 seq INTEGER PRIMARY KEY, org TEXT NOT NULL, brand TEXT NOT NULL, client TEXT NOT NULL,
 actor_grant TEXT NOT NULL REFERENCES grant_record(id), target_grant TEXT NOT NULL REFERENCES grant_record(id),
 target_issuer TEXT NOT NULL, target_subject TEXT NOT NULL, target_role TEXT NOT NULL,
 event TEXT NOT NULL CHECK(event IN('assign','enable','disable')), generation INTEGER NOT NULL CHECK(typeof(generation)='integer' AND generation BETWEEN 1 AND 9007199254740991),
 UNIQUE(target_grant,generation));
CREATE TRIGGER admin_event_no_replace BEFORE INSERT ON admin_event WHEN EXISTS(SELECT 1 FROM admin_event WHERE seq=NEW.seq OR (target_grant,generation)=(NEW.target_grant,NEW.generation)) BEGIN SELECT RAISE(ABORT,'immutable event'); END;
CREATE TRIGGER admin_event_no_update BEFORE UPDATE ON admin_event BEGIN SELECT RAISE(ABORT,'immutable event'); END;
CREATE TRIGGER admin_event_no_delete BEFORE DELETE ON admin_event BEGIN SELECT RAISE(ABORT,'immutable event'); END;
CREATE TRIGGER admin_event_assign AFTER INSERT ON admin_event WHEN NEW.event='assign' BEGIN
 INSERT INTO grant_record(id,issuer,subject,role,org,brand,client,enabled,epoch)
 SELECT NEW.target_grant,NEW.target_issuer,NEW.target_subject,NEW.target_role,NEW.org,NEW.brand,NEW.client,1,1 WHERE NEW.generation=1;
 SELECT CASE WHEN changes()<>1 THEN RAISE(ABORT,'assignment failed') END;
END;
CREATE TRIGGER admin_event_transition AFTER INSERT ON admin_event WHEN NEW.event IN('enable','disable') BEGIN
 UPDATE grant_record SET enabled=(NEW.event='enable'),epoch=NEW.generation WHERE (id,issuer,subject,role,org,brand,client)=(NEW.target_grant,NEW.target_issuer,NEW.target_subject,NEW.target_role,NEW.org,NEW.brand,NEW.client) AND epoch=NEW.generation-1 AND enabled<>(NEW.event='enable');
 SELECT CASE WHEN changes()<>1 THEN RAISE(ABORT,'transition failed') END;
END;
