#ifndef OFFSETS_24A446_H
#define OFFSETS_24A446_H

#include "offsets.h"

static KRWDuoRemoteCallOffsets* get_offsets_24A446(KRWDuoRemoteCallTarget target) {
    static KRWDuoRemoteCallOffsets offsets;
    
    // FORCED D47AP ALIGNMENT FOR ALL IOS 27 RUNS
    offsets.allproc = 0xfffffff00b7d4280;
    offsets.proc_list = 0x8;
    offsets.proc_name = 0x381;
    offsets.proc_ro = 0x0;     // Ksafe Mandatory
    offsets.proc_task = 0x0;   // Ksafe Mandatory
    offsets.task_itk_space = 0x300;
    offsets.thread_ast = 0x440;
    offsets.thread_ro_task = 0x28;
    offsets.ksafe_required = true;

    return &offsets;
}

#endif
