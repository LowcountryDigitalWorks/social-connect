

CREATE TABLE org(id TEXT PRIMARY KEY NOT NULL,enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),epoch INTEGER NOT NULL CHECK(typeof(epoch)='integer' AND epoch BETWEEN 1 AND 9007199254740991));
CREATE TABLE brand(org TEXT NOT NULL,id TEXT NOT NULL,enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),epoch INTEGER NOT NULL CHECK(typeof(epoch)='integer' AND epoch BETWEEN 1 AND 9007199254740991),PRIMARY KEY(org,id),FOREIGN KEY(org) REFERENCES org(id));
CREATE TABLE client(org TEXT NOT NULL,brand TEXT NOT NULL,id TEXT NOT NULL,enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),epoch INTEGER NOT NULL CHECK(typeof(epoch)='integer' AND epoch BETWEEN 1 AND 9007199254740991),PRIMARY KEY(org,brand,id),FOREIGN KEY(org,brand) REFERENCES brand(org,id));
CREATE TABLE host(origin TEXT PRIMARY KEY NOT NULL,issuer TEXT NOT NULL,audience TEXT NOT NULL,org TEXT NOT NULL,brand TEXT NOT NULL,enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),epoch INTEGER NOT NULL CHECK(typeof(epoch)='integer' AND epoch BETWEEN 1 AND 9007199254740991),FOREIGN KEY(org) REFERENCES org(id));
CREATE TABLE grant_record(id TEXT PRIMARY KEY NOT NULL,issuer TEXT NOT NULL,subject TEXT NOT NULL,role TEXT NOT NULL,org TEXT NOT NULL,brand TEXT NOT NULL,client TEXT NOT NULL,enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),epoch INTEGER NOT NULL CHECK(typeof(epoch)='integer' AND epoch BETWEEN 1 AND 9007199254740991),UNIQUE(issuer,subject,role,org,brand,client),FOREIGN KEY(org) REFERENCES org(id),CHECK((role='org_admin' AND brand='' AND client='') OR (role='brand_admin' AND brand<>'' AND client='') OR (role IN ('operator','customer') AND brand<>'' AND client<>'')));
CREATE TABLE invite(management_id TEXT NOT NULL UNIQUE CHECK(length(management_id)=32 AND management_id NOT GLOB '*[^0-9a-f]*'),digest TEXT PRIMARY KEY NOT NULL CHECK(length(digest)=64 AND digest NOT GLOB '*[^0-9a-f]*'),org TEXT NOT NULL,brand TEXT NOT NULL,client TEXT NOT NULL,issuer_grant TEXT NOT NULL REFERENCES grant_record(id),recipient_grant TEXT NOT NULL REFERENCES grant_record(id),issuer_epoch INTEGER NOT NULL,recipient_epoch INTEGER NOT NULL,org_epoch INTEGER NOT NULL,brand_epoch INTEGER NOT NULL,client_epoch INTEGER NOT NULL,issue_host TEXT NOT NULL REFERENCES host(origin),issue_host_epoch INTEGER NOT NULL,redeem_host TEXT NOT NULL REFERENCES host(origin),redeem_host_epoch INTEGER NOT NULL,issued INTEGER NOT NULL,expiry INTEGER NOT NULL,state TEXT NOT NULL CHECK(state IN ('pending','redeemed','revoked')),attempt TEXT UNIQUE CHECK(attempt IS NULL OR (length(attempt)=64 AND attempt NOT GLOB '*[^0-9a-f]*')),FOREIGN KEY(org,brand,client) REFERENCES client(org,brand,id),CHECK(typeof(issued)='integer' AND typeof(expiry)='integer' AND issued>=0 AND expiry>issued AND expiry-issued<=900),CHECK((state='redeemed')=(attempt IS NOT NULL)));
CREATE TABLE audit(seq INTEGER PRIMARY KEY,kind TEXT NOT NULL,object_id TEXT NOT NULL,old_value TEXT,new_value TEXT);
CREATE TRIGGER grant_scope BEFORE INSERT ON grant_record WHEN (NEW.brand<>'' AND NOT EXISTS(SELECT 1 FROM brand b WHERE (b.org,b.id)=(NEW.org,NEW.brand))) OR (NEW.client<>'' AND NOT EXISTS(SELECT 1 FROM client c WHERE (c.org,c.brand,c.id)=(NEW.org,NEW.brand,NEW.client))) BEGIN SELECT RAISE(ABORT,'orphan grant'); END;
CREATE TRIGGER host_scope BEFORE INSERT ON host WHEN NEW.brand<>'' AND NOT EXISTS(SELECT 1 FROM brand b WHERE (b.org,b.id)=(NEW.org,NEW.brand)) BEGIN SELECT RAISE(ABORT,'orphan host'); END;
CREATE TRIGGER org_no_replace BEFORE INSERT ON org WHEN NEW.epoch<>1 OR EXISTS(SELECT 1 FROM org x WHERE x.id=NEW.id) BEGIN SELECT RAISE(ABORT,'retain generation history'); END;
CREATE TRIGGER org_no_delete BEFORE DELETE ON org BEGIN SELECT RAISE(ABORT,'retain tombstone'); END;
CREATE TRIGGER org_change BEFORE UPDATE ON org WHEN NEW.id<>OLD.id OR NEW.epoch<>OLD.epoch+1 OR NEW.enabled=OLD.enabled BEGIN SELECT RAISE(ABORT,'invalid generation transition'); END;
CREATE TRIGGER org_audit AFTER UPDATE ON org BEGIN INSERT INTO audit(kind,object_id,old_value,new_value) VALUES('org',NEW.id,OLD.epoch,NEW.epoch); END;
CREATE TRIGGER brand_no_replace BEFORE INSERT ON brand WHEN NEW.epoch<>1 OR EXISTS(SELECT 1 FROM brand x WHERE x.org=NEW.org AND x.id=NEW.id) BEGIN SELECT RAISE(ABORT,'retain generation history'); END;
CREATE TRIGGER brand_no_delete BEFORE DELETE ON brand BEGIN SELECT RAISE(ABORT,'retain tombstone'); END;
CREATE TRIGGER brand_change BEFORE UPDATE ON brand WHEN NEW.org<>OLD.org OR NEW.id<>OLD.id OR NEW.epoch<>OLD.epoch+1 OR NEW.enabled=OLD.enabled BEGIN SELECT RAISE(ABORT,'invalid generation transition'); END;
CREATE TRIGGER brand_audit AFTER UPDATE ON brand BEGIN INSERT INTO audit(kind,object_id,old_value,new_value) VALUES('brand',NEW.org||':'||NEW.id,OLD.epoch,NEW.epoch); END;
CREATE TRIGGER client_no_replace BEFORE INSERT ON client WHEN NEW.epoch<>1 OR EXISTS(SELECT 1 FROM client x WHERE x.org=NEW.org AND x.brand=NEW.brand AND x.id=NEW.id) BEGIN SELECT RAISE(ABORT,'retain generation history'); END;
CREATE TRIGGER client_no_delete BEFORE DELETE ON client BEGIN SELECT RAISE(ABORT,'retain tombstone'); END;
CREATE TRIGGER client_change BEFORE UPDATE ON client WHEN NEW.org<>OLD.org OR NEW.brand<>OLD.brand OR NEW.id<>OLD.id OR NEW.epoch<>OLD.epoch+1 OR NEW.enabled=OLD.enabled BEGIN SELECT RAISE(ABORT,'invalid generation transition'); END;
CREATE TRIGGER client_audit AFTER UPDATE ON client BEGIN INSERT INTO audit(kind,object_id,old_value,new_value) VALUES('client',NEW.org||':'||NEW.brand||':'||NEW.id,OLD.epoch,NEW.epoch); END;
CREATE TRIGGER host_no_replace BEFORE INSERT ON host WHEN NEW.epoch<>1 OR EXISTS(SELECT 1 FROM host x WHERE x.origin=NEW.origin) BEGIN SELECT RAISE(ABORT,'retain generation history'); END;
CREATE TRIGGER host_no_delete BEFORE DELETE ON host BEGIN SELECT RAISE(ABORT,'retain tombstone'); END;
CREATE TRIGGER host_change BEFORE UPDATE ON host WHEN NEW.origin<>OLD.origin OR NEW.issuer<>OLD.issuer OR NEW.audience<>OLD.audience OR NEW.org<>OLD.org OR NEW.brand<>OLD.brand OR NEW.epoch<>OLD.epoch+1 OR NEW.enabled=OLD.enabled BEGIN SELECT RAISE(ABORT,'invalid generation transition'); END;
CREATE TRIGGER host_audit AFTER UPDATE ON host BEGIN INSERT INTO audit(kind,object_id,old_value,new_value) VALUES('host',NEW.origin,OLD.epoch,NEW.epoch); END;
CREATE TRIGGER grant_record_no_replace BEFORE INSERT ON grant_record WHEN NEW.epoch<>1 OR EXISTS(SELECT 1 FROM grant_record x WHERE x.id=NEW.id OR (x.issuer=NEW.issuer AND x.subject=NEW.subject AND x.role=NEW.role AND x.org=NEW.org AND x.brand=NEW.brand AND x.client=NEW.client)) BEGIN SELECT RAISE(ABORT,'retain generation history'); END;
CREATE TRIGGER grant_record_no_delete BEFORE DELETE ON grant_record BEGIN SELECT RAISE(ABORT,'retain tombstone'); END;
CREATE TRIGGER grant_record_change BEFORE UPDATE ON grant_record WHEN NEW.id<>OLD.id OR NEW.issuer<>OLD.issuer OR NEW.subject<>OLD.subject OR NEW.role<>OLD.role OR NEW.org<>OLD.org OR NEW.brand<>OLD.brand OR NEW.client<>OLD.client OR NEW.epoch<>OLD.epoch+1 OR NEW.enabled=OLD.enabled BEGIN SELECT RAISE(ABORT,'invalid generation transition'); END;
CREATE TRIGGER grant_record_audit AFTER UPDATE ON grant_record BEGIN INSERT INTO audit(kind,object_id,old_value,new_value) VALUES('grant_record',NEW.id,OLD.epoch,NEW.epoch); END;
CREATE TRIGGER invite_no_replace BEFORE INSERT ON invite WHEN NEW.state<>'pending' OR EXISTS(SELECT 1 FROM invite i WHERE i.digest=NEW.digest) BEGIN SELECT RAISE(ABORT,'retain invite history'); END;
CREATE TRIGGER invite_no_delete BEFORE DELETE ON invite BEGIN SELECT RAISE(ABORT,'retain invitation tombstone'); END;
CREATE TRIGGER invite_issue_audit AFTER INSERT ON invite BEGIN INSERT INTO audit(kind,object_id,new_value) VALUES('invite',NEW.digest,NEW.state); END;
CREATE TRIGGER invite_transition_audit AFTER UPDATE ON invite BEGIN INSERT INTO audit(kind,object_id,old_value,new_value) VALUES('invite',NEW.digest,OLD.state,NEW.state); END;
CREATE TRIGGER invite_transition_guard BEFORE UPDATE ON invite WHEN OLD.state<>'pending' OR NEW.state NOT IN ('redeemed','revoked') OR NEW.digest<>OLD.digest OR NEW.org<>OLD.org OR NEW.brand<>OLD.brand OR NEW.client<>OLD.client OR NEW.issuer_grant<>OLD.issuer_grant OR NEW.recipient_grant<>OLD.recipient_grant OR NEW.issuer_epoch<>OLD.issuer_epoch OR NEW.recipient_epoch<>OLD.recipient_epoch OR NEW.org_epoch<>OLD.org_epoch OR NEW.brand_epoch<>OLD.brand_epoch OR NEW.client_epoch<>OLD.client_epoch OR NEW.issue_host<>OLD.issue_host OR NEW.issue_host_epoch<>OLD.issue_host_epoch OR NEW.redeem_host<>OLD.redeem_host OR NEW.redeem_host_epoch<>OLD.redeem_host_epoch OR NEW.issued<>OLD.issued OR NEW.expiry<>OLD.expiry BEGIN SELECT RAISE(ABORT,'invalid invite transition'); END;
CREATE TRIGGER invite_management_immutable BEFORE UPDATE ON invite WHEN NEW.management_id<>OLD.management_id BEGIN SELECT RAISE(ABORT,'immutable management id'); END;

-- DEV35: permanent synthetic pilot subject hold, trusted DB maintenance lane only.
-- Deliberately no HTTP endpoint, no tenant-admin permission and no automatic restoration.
CREATE TABLE subject_hold(
 issuer TEXT NOT NULL CHECK(length(issuer) BETWEEN 1 AND 253),
 subject TEXT NOT NULL CHECK(length(subject) BETWEEN 1 AND 128 AND subject NOT GLOB '*[^A-Za-z0-9_-]*'),
 PRIMARY KEY(issuer,subject));
CREATE INDEX grant_subject_lookup ON grant_record(issuer,subject,enabled);
CREATE TRIGGER subject_hold_no_replace BEFORE INSERT ON subject_hold WHEN EXISTS(SELECT 1 FROM subject_hold s WHERE (s.issuer,s.subject)=(NEW.issuer,NEW.subject)) BEGIN SELECT RAISE(ABORT,'retain subject hold'); END;
CREATE TRIGGER subject_hold_no_update BEFORE UPDATE ON subject_hold BEGIN SELECT RAISE(ABORT,'retain subject hold'); END;
CREATE TRIGGER subject_hold_no_delete BEFORE DELETE ON subject_hold BEGIN SELECT RAISE(ABORT,'retain subject hold'); END;
CREATE TRIGGER subject_hold_apply AFTER INSERT ON subject_hold BEGIN
 UPDATE grant_record SET enabled=0,epoch=epoch+1 WHERE (issuer,subject)=(NEW.issuer,NEW.subject) AND enabled=1;
 SELECT CASE WHEN EXISTS(SELECT 1 FROM grant_record g WHERE (g.issuer,g.subject)=(NEW.issuer,NEW.subject) AND g.enabled=1) THEN RAISE(ABORT,'subject hold incomplete') END;
END;
CREATE TRIGGER grant_subject_hold_insert BEFORE INSERT ON grant_record WHEN NEW.enabled=1 AND EXISTS(SELECT 1 FROM subject_hold s WHERE (s.issuer,s.subject)=(NEW.issuer,NEW.subject)) BEGIN SELECT RAISE(ABORT,'subject held'); END;
CREATE TRIGGER grant_subject_hold_update BEFORE UPDATE ON grant_record WHEN NEW.enabled=1 AND EXISTS(SELECT 1 FROM subject_hold s WHERE (s.issuer,s.subject)=(NEW.issuer,NEW.subject)) BEGIN SELECT RAISE(ABORT,'subject held'); END;

-- DEV36 greenfield relational defense in depth. No existing database migration.
CREATE UNIQUE INDEX host_issuer_audience_unique ON host(issuer,audience);
-- Prevent INSERT OR REPLACE from bypassing retained host history via the new unique key.
CREATE TRIGGER host_audience_no_replace BEFORE INSERT ON host
 WHEN EXISTS(SELECT 1 FROM host h WHERE (h.issuer,h.audience)=(NEW.issuer,NEW.audience))
 BEGIN SELECT RAISE(ABORT,'retain host audience history'); END;
CREATE INDEX host_scope_lookup ON host(org,brand,issuer,enabled);
CREATE INDEX grant_scope_lookup ON grant_record(org,brand,client,enabled);
CREATE INDEX invite_scope_lookup ON invite(org,brand,client,recipient_grant,state);
-- Redundant parent checks: refuse orphan insertion even in a local SQLite fixture with FKs disabled.
CREATE TRIGGER brand_parent_guard BEFORE INSERT ON brand WHEN NOT EXISTS(SELECT 1 FROM org WHERE id=NEW.org) BEGIN SELECT RAISE(ABORT,'orphan brand'); END;
CREATE TRIGGER client_parent_guard BEFORE INSERT ON client WHEN NOT EXISTS(SELECT 1 FROM brand b JOIN org o ON o.id=b.org WHERE (b.org,b.id)=(NEW.org,NEW.brand)) BEGIN SELECT RAISE(ABORT,'orphan client'); END;
CREATE TRIGGER host_parent_guard BEFORE INSERT ON host WHEN NOT EXISTS(SELECT 1 FROM org WHERE id=NEW.org) BEGIN SELECT RAISE(ABORT,'orphan host'); END;
CREATE TRIGGER grant_parent_guard BEFORE INSERT ON grant_record WHEN NOT EXISTS(SELECT 1 FROM org WHERE id=NEW.org) BEGIN SELECT RAISE(ABORT,'orphan grant'); END;
