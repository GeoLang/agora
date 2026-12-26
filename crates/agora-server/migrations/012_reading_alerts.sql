create table reading_alerts (
    id uuid primary key,
    doc_id uuid not null references documents (id) on delete cascade,
    name text not null,
    asset_id text,
    kind text not null,
    threshold_op text not null check (threshold_op in ('gt', 'lt')),
    threshold_value double precision not null,
    webhook_url text,
    webhook_secret text,
    created_by text not null,
    created_at timestamptz not null default now(),
    last_error text
);

create index reading_alerts_doc_id_index on reading_alerts (doc_id, kind);

create table reading_alert_states (
    alert_id uuid not null references reading_alerts (id) on delete cascade,
    asset_id text not null,
    latest_at timestamptz,
    past_limit boolean not null default false,
    alerted_at timestamptz,
    primary key (alert_id, asset_id)
);

alter table notifications
    add column alert_id uuid references reading_alerts (id) on delete cascade;

alter table notifications drop constraint notifications_name_one_target;

alter table notifications
    add constraint notifications_name_one_target
    check (num_nonnulls(comment_id, watch_id, alert_id) = 1);

create index notifications_alert_index on notifications (alert_id);
