-- Whether the running tag still points at the running digest (D-166):
-- same, changed, tag_gone (the tag no longer exists), unknown (not checked).
ALTER TABLE image_updates ADD COLUMN drift text NOT NULL DEFAULT 'unknown'
  CHECK (drift IN ('same', 'changed', 'tag_gone', 'unknown'));
