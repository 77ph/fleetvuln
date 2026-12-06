# fleetvuln application profile (format: docs/app-profiles.md). One directive per line, fields separated by TABs.
app	wordpress
title	WordPress
marker	wp-includes/version.php
subdir	wordpress
subdir	wp
version	php-assign	wp-includes/version.php	wp_version
component	cpe	wordpress:wordpress
runtime	php
# plugins and themes: every directory (or single file) below; its version from the file header WordPress reads
ext	WordPress:Plugin	wp-content/plugins/*	header	*.php	Version	Plugin Name
ext	WordPress:Theme	wp-content/themes/*	header	style.css	Version	Theme Name
# how vulnerability records name the extensions (server side): the slug is the directory name
cna-collection	WordPress:Plugin	wordpress.org/plugins
cna-collection	WordPress:Theme	wordpress.org/themes
cpe-target-sw	wordpress	WordPress:Plugin
ref-slug	WordPress:Plugin	plugins\.trac\.wordpress\.org/(?:browser|changeset/\d+|log)/([a-z0-9][a-z0-9-]*)
ref-slug	WordPress:Plugin	(?:[a-z]{2}\.)?wordpress\.org/plugins/([a-z0-9][a-z0-9-]*)
ref-slug	WordPress:Plugin	downloads\.wordpress\.org/plugin/([a-z0-9][a-z0-9-]*)
ref-slug	WordPress:Theme	themes\.trac\.wordpress\.org/(?:browser|changeset/\d+|log)/([a-z0-9][a-z0-9-]*)
ref-slug	WordPress:Theme	(?:[a-z]{2}\.)?wordpress\.org/themes/([a-z0-9][a-z0-9-]*)
text-kind	WordPress:Theme	\btheme\b[^.]{0,120}?\bfor\s+WordPress\b|\bWordPress\s+theme\b
text-kind	WordPress:Plugin	\bplugin\b[^.]{0,120}?\bfor\s+WordPress\b|\bWordPress\s+plugin\b
