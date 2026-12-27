-- initialize two connections to the same database
.connection 0
.open "file:main?vfs=graft"
.connection 1
.open "file:main?vfs=graft"

-- local commits are not synced unless that is set
pragma graft_sync_local_commits;
create table t(a);
insert into t values (1);

-- the barrier, which returns nothing
pragma graft_sync_local;

-- the setting applies to all connections
pragma graft_sync_local_commits = on;
.connection 0
pragma graft_sync_local_commits;
insert into t values (2);

-- it does not depend on the one of SQLite
pragma synchronous = off;
insert into t values (3);
pragma graft_sync_local_commits;

-- what a transaction has written so far cannot be synced
begin;
insert into t values (4);
pragma graft_sync_local;
commit;
pragma graft_sync_local;
select count(*) from t;

-- mistakes
pragma graft_sync_local = on;
pragma graft_sync_local_commits = full;
pragma graft_sync_local_commits = off;
