// Package media provides structural validation of MP4 and WebP media files,
// matching the formats supported by Rust libsignal's media crate.
//
// Validate checks the structure of MP4 and WebP data. For MP4 it also moves the
// moov box in front of mdat when needed. It does not remove metadata.
//
// Sanitize is a deprecated shim that routes by media type: MP4 and WebP go to
// Validate, and JPEG, PNG and GIF go to pkg/media/goextensions.
//
// JPEG, PNG, and GIF support is NOT part of Rust libsignal's media crate.
// Callers needing those formats should use the sibling package
// pkg/media/goextensions, which provides go-libsignal-specific implementations
// of JPEG/PNG sanitization and GIF validation.
package media
