-- Add rrule + tz to message_calendar_events on the control/primary DB.
--
-- db/mail-plane-bootstrap.sql and db/scripts/0003_mail_db_rrule_tz.sql add
-- these columns to overflow mail DBs, but no migration ever added them to
-- the primary DB. A fresh single-DB deploy (the default) therefore lacked
-- them, and opening any thread failed in getThreadDetail with
-- "D1_ERROR: no such column: ce.rrule", because web/src/lib/queries.ts
-- selects ce.rrule / ce.tz from this table.

ALTER TABLE message_calendar_events ADD COLUMN rrule TEXT;
ALTER TABLE message_calendar_events ADD COLUMN tz    TEXT;
