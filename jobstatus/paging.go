package jobstatus

import "github.com/shouni/go-utils/paging"

// PageMeta is the metadata a listing screen needs to render pagination.
//
// It is go-utils' paging.PageMeta, so every listing returns one JSON shape and
// edge values such as an empty list's total_pages and page 1's prev_page cannot
// disagree for an M2M client that reads several services through one type.
type PageMeta = paging.PageMeta
