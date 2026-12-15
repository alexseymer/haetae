-- Organisation-level chat destinations (#62): the signed webhook and ntfy.
-- They are not linked by a user, so they have no chat_accounts row; their
-- messages carry a NULL account_id, like web rows. Only the channel check on
-- chat_messages changes; chat_accounts and chat_link_codes stay as they are.

ALTER TABLE chat_messages DROP CONSTRAINT IF EXISTS chat_messages_channel_check;
ALTER TABLE chat_messages ADD CONSTRAINT chat_messages_channel_check
  CHECK (channel IN ('web', 'telegram', 'slack', 'email', 'signal', 'webhook', 'ntfy'));
