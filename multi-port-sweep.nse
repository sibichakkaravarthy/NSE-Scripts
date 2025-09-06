-- Filename: multi-port-sweep.nse
--
-- Usage:
--   nmap --script ./multi-port-sweep.nse --script-args="ports=22,80,8080" <target-range>
--
-- Example:
--   nmap --script ./multi-port-sweep.nse --script-args="ports=22,80,8080" 192.168.1.0/24
--
-- Description:
--   This script performs a port sweep across multiple ports for all hosts in a range.
--   It quickly identifies which hosts have which ports open.

description = [[
Performs a port sweep across multiple ports for all hosts.
Useful for finding common services across a subnet.
]]

---
-- @args ports Comma-separated list of TCP ports to sweep. Default: 22,80,443
--
-- @usage
-- nmap --script ./multi-port-sweep.nse --script-args="ports=22,80,8080" 192.168.1.0/24
--
-- @output
-- Host: 192.168.1.10
--   22/tcp open
--   80/tcp closed
--   8080/tcp open
-- Host: 192.168.1.15
--   22/tcp closed
--   80/tcp open

author = "Sibi"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"discovery", "safe"}

local nmap = require "nmap"
local stdnse = require "stdnse"

-- Read port list from args or use defaults
local port_list = stdnse.get_script_args("ports") or "22,80,443"
local ports = {}
for p in string.gmatch(port_list, '([^,]+)') do
  table.insert(ports, tonumber(p))
end

-- Rule: run once per host
hostrule = function(host)
  return true
end

-- Action for each host
action = function(host)
  local results = {}

  if host.status ~= "up" then
    return nil
  end

  for _, p in ipairs(ports) do
    local state = nmap.get_port_state(host, { number = p, protocol = "tcp" })
    if state then
      table.insert(results, string.format("%d/tcp %s", p, state))
    end
  end

  if #results > 0 then
    return stdnse.format_output(true, results)
  end
end
