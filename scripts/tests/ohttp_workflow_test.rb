# Copyright © 2026 Znewco, Inc. (d/b/a Zcash Open Development Lab)
# SPDX-License-Identifier: AGPL-3.0-only
#
# This file is part of ZODL Slipstream.
#
# ZODL Slipstream is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License,
# version 3 only, as published by the Free Software Foundation.
#
# ZODL Slipstream is distributed in the hope that it will be useful, but
# WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
# Affero General Public License for more details.
#
# Commercial licensing: see COMMERCIAL-LICENSE.md.

require "yaml"

root = File.expand_path("../..", __dir__)
ci = File.join(root, ".github/workflows/ci.yml")
workflow = YAML.load_file(ci)
cargo_jobs = workflow.fetch("jobs").select do |_, job|
  job.fetch("steps", []).any? { |step| step.fetch("run", "").match?(/\bcargo (test|check|clippy|doc)\b/) }
end
raise "no Cargo jobs checked" if cargo_jobs.empty?
# zodl-ohttp-client comes from crates.io, so no job needs a token to fetch it.
cargo_jobs.each do |name, job|
  if job.fetch("steps").any? { |step| step.fetch("uses", "").include?("authorize-private-ohttp") }
    raise "#{name}: still mints a token for the public zodl-ohttp repository"
  end
end
raise "the private OHTTP authorization action remains" if Dir.exist?(File.join(root, ".github/actions/authorize-private-ohttp"))
# The forbidden name is built from two parts so that this file itself stays clear of the repo-wide grep.
raise "OHTTP build-time configuration remains in the workflow" if File.read(ci, encoding: "UTF-8").include?("ZODL_" + "OHTTP")
manifest = File.read(File.join(root, "core/Cargo.toml"), encoding: "UTF-8")
lock = File.read(File.join(root, "Cargo.lock"), encoding: "UTF-8")
raise "old dependency URL" if [manifest, lock].any? { |text| text.include?("https://github.com/zodl-inc/ohttp.git") }
# zodl-ohttp-client 2.4.0 is required. Until 2.4.0 is on crates.io it may come from the public
# zodl-inc/zodl-ohttp repository at exactly the pinned commit, through the workspace
# `[patch.crates-io]` only (core/Cargo.toml keeps the crates.io requirement). Once published, the
# patch goes and the lock resolves the crates.io release, which keeps slipstream publishable there
# (cargo publish refuses git dependencies).
OHTTP_PIN = "13652745a39363fac7008167e8a7198734fee07b"
workspace = File.read(File.join(root, "Cargo.toml"), encoding: "UTF-8")
raise "zodl-ohttp-client comes from git in core/Cargo.toml" if manifest.include?("github.com/zodl-inc/zodl-ohttp")
dependency = manifest[/^zodl-ohttp-client = .*$/]
raise "zodl-ohttp-client is not the 2.4.0 release" unless dependency&.include?('version = "2.4.0"')
patch = workspace[/^zodl-ohttp-client = .*$/]
if patch && !patch.include?(%(git = "https://github.com/zodl-inc/zodl-ohttp", rev = "#{OHTTP_PIN}"))
  raise "the workspace patch of zodl-ohttp-client is not the pinned zodl-ohttp commit"
end
locked = lock[/^\[\[package\]\]\nname = "zodl-ohttp-client"\n.*?\n\n/m]
raise "Cargo.lock does not resolve zodl-ohttp-client 2.4.0" unless locked&.include?('version = "2.4.0"')
source = patch ? %(source = "git+https://github.com/zodl-inc/zodl-ohttp?rev=#{OHTTP_PIN}#) : 'source = "registry+https://github.com/rust-lang/crates.io-index"'
raise "Cargo.lock does not resolve zodl-ohttp-client 2.4.0 from #{patch ? "the pinned commit" : "crates.io"}" unless locked.include?(source)
puts "OHTTP workflow contract: #{cargo_jobs.length} Cargo jobs need no private token; zodl-ohttp-client 2.4.0 comes from #{patch ? "the pinned public commit" : "crates.io"}"
