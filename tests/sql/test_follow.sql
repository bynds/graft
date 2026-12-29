-- initialize two connections to the same database
.connection 0
.open "file:main?vfs=graft"
pragma graft_switch="5rMJkf2zHE-2xMqqKcN8RLZh:74ggc1B6R4-2kkvcy9fi4CHJ:74ggc1B6jg-2udz14pbDayZC";
.connection 1
.open "file:main?vfs=graft"

-- a retired log is not followed unless that is set
pragma graft_follow_successors;
pragma graft_follow_successors = on;

-- the setting applies to all connections
.connection 0
pragma graft_follow_successors;

-- nothing changes for a log that is not retired
create table t(a);
insert into t values (1);
pragma graft_push;
pragma graft_pull;
pragma graft_successor;
pragma graft_status;
pragma graft_follow;
select count(*) from t;

-- mistakes
begin;
select count(*) from t;
pragma graft_follow;
commit;
pragma graft_follow = on;
pragma graft_follow_successors = maybe;
pragma graft_follow_successors = off;
