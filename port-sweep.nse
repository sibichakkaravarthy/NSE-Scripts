-- Filename: port-sweep.nse
--
-- Usage:
--   nmap --script ./port-sweep.nse --script-args=port=22 <target-range>
--
-- Example:
--   nmap --script ./port-sweep.nse --script-args=port=22 192.168.1.0/24
--
-- Description:
--   This script performs a port sweep, checking a given port across many hosts.

description = [[
Performs a port sweep: scans a single port across multiple hosts.
Useful for quickly finding which machines run a particular service.
]]

---
-- @args port The TCP port number to sweep. Default: 22
--
-- @usage
-- nmap --script ./port-sweep.nse --script-args=port=445 192.168.1.0/24
--
-- @output
-- Host: 192.168.1.10 has port 22 open
-- Host: 192.168.1.15 has port 22 closed

author = "Sibi"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"discovery", "safe"}

local nmap = require "nmap"
local shortport = require "shortport"
local stdnse = require "stdnse"

-- Get user-specified port (default: 22)
local target_port = stdnse.get_script_args("port") or 22
target_port = tonumber(target_port)

-- NSE rule: run only for the specified TCP port
portrule = shortport.portnumber(target_port, "tcp")

-- Main action
action = function(host, port)
  if host.status ~= "up" then
    return nil
  end

  if port.state == "open" then
    return "Host " .. host.ip .. " has port " .. port.number .. " open"
  elseif port.state == "closed" then
    return "Host " .. host.ip .. " has port " .. port.number .. " closed"
  else
    return "Host " .. host.ip .. " has port " .. port.number .. " in state: " .. port.state
  end
end
