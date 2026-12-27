//go:build !unix

package evidence

// O_EXCL already refuses an existing name, link or not.
const oNoFollow = 0
