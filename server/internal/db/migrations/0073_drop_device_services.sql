-- The device Services tab is gone (Ghost Shell's Services panel reads services live from the device), so agents no
-- longer report a service list and the server no longer keeps one.
update devices set inventory = inventory - 'services' where inventory ? 'services';
