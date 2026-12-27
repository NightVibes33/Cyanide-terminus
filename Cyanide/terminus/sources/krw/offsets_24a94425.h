#ifndef OFFSETS_24A94425_H
#define OFFSETS_24A94425_H

#include "offsets.h"

static KRWDuoRemoteCallOffsets* get_offsets_24A446(KRWDuoRemoteCallTarget target) {
    static KRWDuoRemoteCallOffsets offsets;

    if (target == KRWDuoRemoteCallTarget24A446IPhone16) {
        // iPhone 16 Standard (D47AP) - Verified 24A446 Release
        offsets.allproc = 0xfffffff00b7d4280;
        offsets.proc_list = 0x8;
        offsets.proc_name = 0x381;
        offsets.proc_ro = 0x0;     // Ksafe Mandatory
        offsets.proc_task = 0x0;   // Ksafe Mandatory
        offsets.task_itk_space = 0x300;
        offsets.thread_ast = 0x440;
        offsets.thread_ro_task = 0x28;
        offsets.ksafe_required = true;
    } 
    else if (target == KRWDuoRemoteCallTarget24A446IPhone16Pro) {
        // iPhone 16 Pro (D93/D94) - 24A446 Base
        offsets.allproc = 0xfffffff00b7d4280;
        offsets.proc_list = 0x10;
        offsets.proc_name = 0x381;
        offsets.proc_ro = 0x0;
        offsets.proc_task = 0x0;
        offsets.task_itk_space = 0x310;
        offsets.thread_ast = 0x434;
        offsets.thread_ro_task = 0x28;
        offsets.ksafe_required = true;
    }

    return &offsets;
}

#endif
