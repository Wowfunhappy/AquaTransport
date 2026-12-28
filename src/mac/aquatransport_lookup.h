#ifndef AQUATRANSPORT_LOOKUP_H
#define AQUATRANSPORT_LOOKUP_H

// lookupd's Wikipedia parse requests with wrapoutputclass= appended, or NULL for any other URL
// or process, or with disable-lookup-fixes set. Caller frees. See aquatransport_lookup.c.
char *tf_lookup_rewrite_url(const char *url);

#endif
