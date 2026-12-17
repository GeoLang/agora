-- the per user quotas count these rows by creator on every insert they limit
create index documents_created_by_index on documents (created_by);

create index attachments_created_by_index on attachments (created_by);
