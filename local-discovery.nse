-- Filename: local-discovery.nse
--
-- Usage:
--   nmap --script ./local-discovery.nse <target-range>
--
-- Example:
--   nmap --script ./local-discovery.nse 192.168.1.0/24
--
-- Description:
--   A basic script to discover live hosts and open ports on the local network.

description = [[
A basic local network scanner script.
It pings hosts and lists open ports (only common ones).
]]

---
-- @usage
-- nmap --script ./local-discovery.nse 192.168.1.0/24
--
-- @output
-- Host: 192.168.1.10
--   Ports: 22/open, 80/open

author = "Sibi"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"discovery", "safe"}

-- Import required NSE libraries
local nmap = require "nmap"
local stdnse = require "stdnse"

-- Rule: run once per host
hostrule = function(host)
  return true
end

-- Define the action function
action = function(host)
  local result = {}

  -- Check if the host is up
  if host.status == "up" then
    table.insert(result, "Host is up: " .. host.ip)
  else
    return nil
  end

  -- Scan for some common ports
  local common_ports = {22, 80, 443, 445, 3389}
  for _, p in ipairs(common_ports) do
    local state = nmap.get_port_state(host, {number=p, protocol="tcp"})
    if state == "open" then
      table.insert(result, "Port " .. p .. " is open")
    end
  end

  return stdnse.format_output(true, result)
end
