#ifndef PTLC_TEST_LAYOUT_ASSERT_H
#define PTLC_TEST_LAYOUT_ASSERT_H

#ifdef __cplusplus
#define PTLC_LAYOUT_ASSERT static_assert
#else
#define PTLC_LAYOUT_ASSERT _Static_assert
#endif

#endif
