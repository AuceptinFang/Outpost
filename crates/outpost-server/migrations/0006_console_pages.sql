-- The policy index orders by submission time, the console pages by row id.
CREATE INDEX applications_by_owner_id ON applications(user_id, id DESC);
