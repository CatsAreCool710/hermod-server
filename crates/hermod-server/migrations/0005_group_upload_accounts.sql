-- Legacy attempts expire after ten minutes. Charge a resumed attempt
-- to its verified account on the first new part.
ALTER TABLE group_uploads ADD COLUMN account BLOB;
