#ifndef CSHARK_INSPECT_H
#define CSHARK_INSPECT_H


/* Launch the interactive "Inspect Last Session" UI.
 * Returns:
 *   1  : inspected and returned to menu normally
 *   0  : no session available (message printed)
 *  -1  : global exit requested (Ctrl+D)
 */
int cshark_inspect_menu(void);

#endif /* CSHARK_INSPECT_H */
