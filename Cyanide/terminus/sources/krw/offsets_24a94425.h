#ifndef KRW_REMOTECALL_OFFSETS_24A94425_H
#define KRW_REMOTECALL_OFFSETS_24A94425_H

#include <dispatch/dispatch.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/sysctl.h>

extern uint64_t TerminusResolvedAllproc;
extern uint64_t TerminusResolvedPidHashDescriptor;
extern uint64_t TerminusResolvedPlatformTaskPolicy;
extern uint32_t TerminusResolvedProcTaskOffset;
extern uint32_t TerminusResolvedThreadTROOffset;
extern uint32_t TerminusResolvedThreadROTaskOffset;
extern uint32_t TerminusResolvedTaskSharedSlideOffset;

/*
 * iPhone19,4 / 24A94425 only.
 *
 * Every value below was checked in the exact full-fileset IDA database for
 * kernelcache.release.iPhone19,4.  This table is intentionally separate from
 * the older 24B156 preflight layout.
 */
typedef struct {
    uint64_t allproc;
    uint64_t pid_hash_descriptor;
    uint64_t platform_task_policy;

    uint32_t proc_list_next;
    uint32_t proc_ro;
    uint32_t proc_ro_ucred;
    uint32_t proc_pid;
    uint32_t proc_name;
    uint32_t proc_task;
    uint32_t proc_pid_hash_link ;
    uint32_t proc_uthlist;
    uint32_t proc_sigacts;
    uint32_t proc_sigmask;
    uint32_t proc_sigignore;
    uint32_t proc_sigcatch;

    uint32_t task_threads;
    uint32_t task_map;
    uint32_t task_itk_space;
    uint32_t task_exc_guard;
    uint32_t task_map_access_flags;
    uint32_t task_shared_region_slide;

    uint32_t vm_map_pmap;

    uint32_t pmap_tte;
    uint32_t pmap_ttep;
    uint32_t pmap_min;
    uint32_t pmap_max;
    uint32_t pmap_pt_attr;
    uint32_t thread_task_threads;
    uint32_t thread_t_tro;
    uint32_t thread_options;
    uint32_t thread_machine_flags;
    uint32_t thread_control_port;
    uint32_t thread_machine_user_state;
    uint32_t thread_machine_kstackptr;
    uint32_t thread_machine_cpu_data;
    uint32_t thread_rop_pid;
    uint32_t thread_jop_pid;
    uint32_t thread_mutex_lck_mtx_data;
    uint32_t thread_ctid;
    uint32_t thread_mach_exc_s_reason;
    uint32_t thread_mach_exc_type;
    uint32_t thread_mach_exc_code;
    uint32_t thread_mach_exc_subcode;
    uint32_t thread_ipc_active;
    uint32_t thread_ast;
    uint32_t thread_size;

    uint32_t cpu_active_thread;
    uint32_t cpu_pending_ast;

    uint32_t uthread_siglist;
    uint32_t uthread_sigbmask;
    uint32_t uthread_list;
    uint32_t thread_zone_element_size = 0x7e8;

    uint32_t thread_ro_owner;
    uint32_t thread_ro_task;
    uint32_t thread_ro_exc_actions;

    uint32_t arm_kernel_saved_state_sp;

    uint32_t ipc_space_table;
    uint32_t ipc_entry_object;
    uint32_t ipc_entry_size;
    uint32_t ipc_port_kobject;
} KRWDuoRemoteCallOffsets;

static const KRWDuoRemoteCallOffsets kKRWDuoRemoteCallOffsets24A94425 = {
    /* proc_iterate / proc_find. */
    .allproc = 0xfffffe000b7cc840ULL,
    .pid_hash_descriptor = 0xfffffe000b883948ULL,
    /* convert_port_to_task policy gate at 0xfffffe000ac04838. */
    .platform_task_policy = 0xfffffe0007ee4d88ULL,

    .proc_list_next = 0x0,
    /* proc_ucred at 0xfffffe000b12bafc: proc->p_ro is a type-5
     * object, owned by the proc at +0x0, with cr_posix at +0x30. */
    .proc_ro = 0x18,
    .proc_ro_ucred = 0x30,
    .proc_pid = 0x60,
    /* 0xfffffe000b11cdfc / 0xfffffe000b11ce40. */
    .proc_name = 0x56d,
    .proc_task = 0x768,
    .proc_pid_hash_link = 0xa0,
    /* Live tagged-list and two-handler differential probes on this build. */
    .proc_uthlist = 0x90,
    .proc_sigacts = 0x190,
    .proc_sigmask = 0x548,
    .proc_sigignore = 0x54c,
    .proc_sigcatch = 0x550,

    /* Thread insertion at 0xfffffe000ac5cdcc. */
    .task_threads = 0x50,
    /* convert_port_to_map at 0xfffffe000ac05ecc. */
    .task_map = 0x28,
    .task_itk_space = 0x310,
    .task_exc_guard = 0x614,
    .task_map_access_flags = 0x6c8,
    /* task_exc_guard is followed by mach_header_vm_address, the I/O and
     * frozen-cseg queue heads, donates_own_pages, then this cached slide. */
    .task_shared_region_slide = 0x644,

    /* Exact authenticated chain at 0xfffffe000ad322fc:
     * task->map is +0x28 / discriminator 0x5ef8 and map->pmap is
     * +0x58 / discriminator 0x250c. */
    .vm_map_pmap = 0x58,

    /* struct pmap on this SPTM build.  The +0x8 ttep use is visible after
     * map->pmap authenticati�n at 0xfffffe000ace388c. */
    .pmap_tte = 0x0,
    .pmap_ttep = 0x8,
    .pmap_min = 0x10,
    .pmap_max = 0x18,
    .pmap_pt_attr = 0x20,
    .thread_task_threads = 0x418,
    .thread_t_tro = 0x428,
    .thread_options = 0xc8,
    /* machine_thread_state_convert_{to,from}_user at
     * 0xfffffe000ad9a820 / 0xfffffe000ad9a4b0 tests bit 0 here before
     * touching the opaque ARM_THREAD_STATE64 pointer fields. */
    .thread_machine_flags = 0x100,
    /* Type-13 thread control port stored at 0xfffffe000ac03b04. */
    .thread_control_port = 0x460,
    /* machine_thread_set_state loads the authenticated arm_saved_state
     * pointer at 0xfffffe000ad9c9f0 before cpying ARM_THREAD_STATE64. */
    .thread_machine_user_state = 0x110,
    /* machine_switch_context at 0xfffffe000ab842c8. */
    .thread_machine_kstackptr = 0x150,
    /* arm64e.x1 machine_switch_context at 0xfffffe000ab842c0 loads the
     * per-thread cpu_data pointer from +0x1b8, then publishes the incoming
     * thread at cpu_data+0x30.  This differs from the older A13 layout. */
    .thread_machine_cpu_data = 0x1b8,
    /* machine_thread_create at 0xfffffe000ad97e10. */
    .thread_rcp_pid = 0x1d0,
    .thread_jop_pid = 0x1d8,
    /* thread_set_exception_ports lock at 0xfffffe000ac06f1c. */
    .thread_mutex_lck_mtx_data = 0x450,
    .thread_ctid = 0x500,
    /* guard exception setup at 0xfffffe000ac5e250. */
    .thread_mach_exc_os_reason = 0x3c8,
    .thread_mach_exc_type = 0x3cc,
     .thread_mach_exc_code = 0x3d0,
    .thread_mach_exc_subcode = 0x3d8,
    .thread_ipc_active = 0x443,
    .thread_ast = 0x444,
    /* `threads` zone startup at 0xfffffe000b460288 passes 0x7e8.
     * The live first-thread/first-uthread tagged-pointer delta is 0x5e8. */
    .thread_size = 0x5e8,

    /* Guard AST propagation at 0xfffffe000ac5e2f0 ORs the thread AST into
     * cpu_data.cpu_pending_ast at +0x4c. */
    .cpu_active_thread = 0x30,
    .cpu_pending_ast = 0x4c,

    /* uU_siglist and uu_list are live-probed.  uu_sigmask is the adjacent
     * exact-build layout inferred from the bounded structure sequence and is
     * not used until separately read back and validated. */
    .uthread_siglist = 0xf4,
    .uthread_sigmask = 0xfc,
    .uthread_list = 0x118,
    .thread_zone_element_size = 0x7e8,

    /* get_thread_ro / thread_set_exception_ports. */
    .thread_ro_owner = 0x0,
    .thread_ro_task = 0x28,
    .thread_ro_exc_actions = 0x30,

    .arm_kernel_saved_state_sp = 0x60,

    .ipc_space_table = 0x48,
    .ipc_entry_object = 0x0,
    .ipc_entry_size = 0x18,
    /* convert_port_to_thread at 0xfffffe000ac060bc. */
    .ipc_port_kobject = 0x50,
};

/*
 * iPhone12,3 / 24B156 (A13).  These are the live-verified offsets from the
 * Terminus 24B156 A13 RemoteCall record.  The 24B156 allproc value is the
 * iPhone12,3 static address; RCResolveProcByPID falls back to the allproc
 * walk because this generation has no verified smr_hash descriptor yet.
 * task_shared_region_slide is the verified A13/24B156 task offset (runtime
 * fallback; the Duo session also rediscovers it from the dyld slide).
 */
static const KRWDuoRemoteCallOffsets kKRWDuoRemoteCallOffsets24B156A13 = {
    .allproc = 0xfffffffcCc�#T������E��6��FW67&�F�"�����Ff�&��F6���Ɩ7������&�5�Ɨ7E��W�B�����&�5�&�������&�5�&��V7&VB��3���&�5��B��c���&�5���R��SV2���&�5�F6���sc����&�5��E��6��Ɩ�������F6��F�&VG2��S���F6�����#����F6���F��76R��3���F6��W�5�wV&R��VV2���F6��6�&VE�&Vv����6ƖFR��c�����f�������S������GFW�������F�&VE�F6��F�&VG2��6c����F�&VE�E�G&���C����F�&VE��F���2��3����F�&VE��6���U�f�w2�����F�&VE�6��G&����'B�����F�&VE��6���U�W6W%�7FFR������F�&VE��6���U��7F6�G"��S���F�&VE��6���U�7U�FF��#���F�&VE�&���B��3����F�&VE�����B��C���F�&VE��WFW���6���G��FF��C3���F�&VE�7F�B��FC����F�&VE��6��W�5��5�&V6����6����F�&VE��6��W�5�G�R��62���F�&VE��6��W�5�6�FR��6#���F�&VE��6��W�5�7V&6�FR��6#����F�&VE�7B��C#B����7U�7F�fU�F�&VB��3���7U�V�F��u�7B��F2����F�&VE�&���v�W"�����F�&VE�&��F6���#����F�&VE�&��W�5�7F���2��3����&���W&�V��6fVE�7FFU�7��c����5�76U�F&�R��C����5�V�G'���&�V7B�����5�V�G'��6��R������5��'E���&�V7B��S��Ӱ����F�R����S��"�#DCCb�W&�V��2F�R6�R&�cFR�7G'V7GW&R���WB0������S��B�#D�CC#R�F�R6�'&W7��F��r6�FR6�FW2&R��7G'V7F����f�"Т���7G'V7F����F6�W2B��Cd�6��gB���ǒF�W6RGv��FR��DD��v��&�2��fS�F�R�Ff�&��Ɩ7����FW"&V���2BF�R6�RFG&W72���VWF��226W&FRW�7BF&vWB6��V�F�W"GW�R6�6��V�Fǒ66WB��gWGW&R'V��B���G�VFVbV�V����%tGV�&V��FT6��F&vWEV�7W�'FVB����%tGV�&V��FT6��F&vWC#D�CC#R���%tGV�&V��FT6��F&vWC#DCCb���%tGV�&V��FT6��F&vWC#DCCd�����%tGV�&V��FT6��F&vWC#DCCd�����Sb���%tGV�&V��FT6��F&vWC#DCCd����Sb���%tGV�&V��FT6��F&vWC#D#Sd2����%tGV�&V��FT6��F&vWC���7FF�2��Ɩ�R��B�%tGV�7�7FV�f�VTWV�2�6��7B6�"���R��6��7B6�"�W�V7FVB����6�"f�VU�cE���Ӱ�6��U�B6��R�6��V�b�f�VR����b�7�67F�'���R���R�f�VR�g6��R��T�������6��R�����6��R�6��V�b�f�VR����&WGW&���Тf�VU�6��V�b�f�VR����u�s��&WGW&�7G&6��f�VR�W�V7FVB�����Р�7FF�2��Ɩ�R�%tGV�&V��FT6��F&vWB�%tGV�&V��FT6��7W'&V�EF&vWB�f��B����7FF�2F�7F6����6U�B��6S��7FF�2�%tGV�&V��FT6��F&vWBF&vWC��F�7F6����6R�f��6R�簢�b��%tGV�7�7FV�f�VTWV�2�&�r��6���R"�&����S��B"�b`���%tGV�7�7FV�f�VTWV�2�&�W&���7fW'6���"�##D�CC#R"�����%tGV�7�7FV�f�VTWV�2�&�W&���7fW'6���"�##D�C#3""�������F�Rf7F�'��&V��7F��VB#D�C#3"'V��B6�&W2F�R6�P�����R�3C3"�"��sb�W&�V��B&�cFR����WB2#D�CC#R�F&vWB��%tGV�&V��FT6��F&vWC#D�CC#S���V�6R�b��%tGV�7�7FV�f�VTWV�2�&�r��6���R"�&����S��""�b`��%tGV�7�7FV�f�VTWV�2�&�W&���7fW'6���"�##DCCb"����F&vWB��%tGV�&V��FT6��F&vWC#DCCc���V�6R�b���%tGV�7�7FV�f�VTWV�2�&�r��6���R"�&����S��"�����%tGV�7�7FV�f�VTWV�2�&�r��6���R"�&����S��""��b`��%tGV�7�7FV�f�VTWV�2�&�W&���7fW'6���"�##DCCb"����F&vWB��%tGV�&V��FT6��F&vWC#DCCd�����V�6R�b��%tGV�7�7FV�f�VTWV�2�&�r��6���R"�&����Sb�""�b`��%tGV�7�7FV�f�VTWV�2�&�W&���7fW'6���"�##DCCb"����F&vWB��%tGV�&V��FT6��F&vWC#DCCd�����Sc���V�6R�b��%tGV�7�7FV�f�VTWV�2�&�r��6���R"�&����Sr�2"�b`��%tGV�7�7FV�f�VTWV�2�&�W&���7fW'6���"�##DCCb"����F&vWB��%tGV�&V��FT6��F&vWC#DCCd����Sc���V�6R�b��%tGV�7�7FV�f�VTWV�2�&�r��6���R"�&����S"�2"�b`��%tGV�7�7FV�f�VTWV�2�&�W&���7fW'6���"�##D#Sb"����F&vWB��%tGV�&V��FT6��F&vWC#D#Sd3���V�6R��F&vWB��%tGV�&V��FT6��F&vWEV�7W�'FVC��Тғ��&WGW&�F&vWC��Р�7FF�2��Ɩ�R6��7B�%tGV�&V��FT6���fg6WG2���%tGV�&V��FT6���fg6WG4f�$7W'&V�EF&vWB�f��B�����%tGV�&V��FT6��F&vWBF&vWB��%tGV�&V��FT6��7W'&V�EF&vWB�����b�F&vWB���%tGV�&V��FT6��F&vWC#D�CC#R���&WGW&�f��%tGV�&V��FT6���fg6WG3#D�CC#S��Т�b�F&vWB���%tGV�&V��FT6��F&vWC#D#Sd2���7FF�2F�7F6����6U�B��6S��7FF�2�%tGV�&V��FT6���fg6WG2�fg6WG3��F�7F6����6R�f��6R�簢�fg6WG2���%tGV�&V��FT6���fg6WG3#D#Sd3��ғ���b�FW&֖�W5&W6��fVEF6�6�&VE6ƖFT�fg6WB����fg6WG2�F6��6�&VE�&Vv����6ƖFRТFW&֖�W5&W6��fVEF6�6�&VE6ƖFT�fg6WC��Т&WGW&�f�fg6WG3��Т�b�F&vWB���%tGV�&V��FT6��F&vWC#DCCb���7FF�2F�7F6����6U�B��6S��7FF�2�%tGV�&V��FT6���fg6WG2�fg6WG3��F�7F6����6R�f��6R�簢�fg6WG2���%tGV�&V��FT6���fg6WG3#D�CC#S���fg6WG2���&�2�T��CcE�2��fffffS#v3��C����fg6WG2��E��6��FW67&�F�"�T��CcE�2��fffffS#�vc�C�����fg6WG2��Ff�&��F6���Ɩ7��T��CcE�2��fffffSvVSFC�����ғ��&WGW&�f�fg6WG3��Т�b�F&vWB���%tGV�&V��FT6��F&vWC#DCCd�����7FF�2F�7F6����6U�B��6S��7FF�2�%tGV�&V��FT6���fg6WG2�fg6WG3��F�7F6����6R�f��6R�簢�fg6WG2���%tGV�&V��FT6���fg6WG3#D�CC#S���W�7B����S���#DCCb�F6�W2�&�5��FW&FR&Vv��2@���fffffS#c�SSB�B��G2��&�2B��f2�&�5�f��@��&Vv��2B�fffffS#c&c��B��G2F�R�BFW67&�F�"@�����2�6��fW'E��'E�F��F6�&Vv��2B�fffffS&3�3#��@����G2F�R�Ff�&��Ɩ7����FW"B��f2����fg6WG2���&�2�T��CcE�2��fffffS#s�3�C����fg6WG2��E��6��FW67&�F�"�T��CcE�2��fffffS#�S3c�����fg6WG2��Ff�&��F6���Ɩ7��T��CcE�2��fffffSvVc����W�7B7&VFR��'BF�B�fffffS&3�ccB7F�&W2F�P��WF�V�F�6FVBG�R�2F�&VB�'BB��CS����Cc�2F�P��f����v��r�W&�VBv�&B�"��F��2�����WB����fg6WG2�F�&VE�6��G&����'B��CS����vWE�F�&VE�&�B�fffffS3F#V2��G2F�&VB��C#���fƖFFW2G&���v�W"B���BvWE�F�&VGF6���G2��#�����fg6WG2�F�&VE�E�G&���C#���fg6WG2�F�&VE�F6��F�&VG2��C���fg6WG2�F�&VE��WFW���6���G��FF��CC����fg6WG2�F�&VE�7F�B��Fc����fg6WG2�F�&VE��5�7F�fR��C6#���fg6WG2�F�&VE�7B��C63���fg6WG2�F�&VE�6��R��VS���fg6WG2�F�&VE����U�V�V�V�E�6��R��vS���W�7BwV&B�FVƗfW'�7F�&W2B�fffffS3#3�#���3B����fg6WG2�F�&VE��6��W�5��5�&V6����63���fg6WG2�F�&VE��6��W�5�G�R��63C���fg6WG2�F�&VE��6��W�5�6�FR��63����fg6WG2�F�&VE��6��W�5�7V&6�FR��6C��ғ��&WGW&�f�fg6WG3��Т�b�F&vWB���%tGV�&V��FT6��F&vWC#DCCd�����Sb���7FF�2F�7F6����6U�B��6S��7FF�2�%tGV�&V��FT6���fg6WG2�fg6WG3��F�7F6����6R�f��6R�簢�fg6WG2���%tGV�&V��FT6���fg6WG3#D�CC#S�������Sb�"�#DCCb�F�R#DCCb�T�d�T��FW&f6R�W�B�0��F�R������WB�W�B6�&VBv�F�F�R����S���'B�6�F�R����F�&VBvV��WG'�ƖW2���&�2f����w2F�R��7E�7FF�7F�73c@��FFv��F�s��E��6��2F�R�F6���r#DCCbFF6��B���Ff�&��F6���Ɩ7��27F����6V���FW"f�"F�R��G7�Т�&W6��fR7FW�B�W7B&Rf���VB&Vf�&RF�R�fW&��F�7V66VVG2����fg6WG2���&�2�T��CcE�2��ffffffc#3C�����fg6WG2��E��6��FW67&�F�"�T��CcE�2��ffffffc#6C#�����fg6WG2��Ff�&��F6���Ɩ7����򠦕���Sb�"�#DCCb&�2���WB���RӃs�"���FW&��&FW"�����Ɨ7BB���U��W�B������U�&Wb���G"B�����&�5�&�B�����BB�#��w'�BB�#�����}�����Ѐ�������Q��хͬ��́��Ё����ɕ�Ё������(����������������ɽ�}ɼ����}хͬ��Ѐ�������ȁ�ɽ�����ɽ�}���Ս�}ͥ锤�(����������������ɽ�}хͬ��́��ɥٕ���Ё�չѥ����������х�����ѡɽ՝�(���������������Q�ɵ����I�ͽ�ٕ�Aɽ�Q�ͭ=��͕и���(���������������͕�̹�ɽ�}���}��͡}����������(���������������͕�̹�ɽ�}����������(���������������͕�̹�ɽ�}хͬ����(���������������͕�̹хͭ}�ѭ}�������������(����������������Q�ɵ����I�ͽ�ٕ����ɽ������͕�̹����ɽ���Q�ɵ����I�ͽ�ٕ����ɽ��(����������������Q�ɵ����I�ͽ�ٕ�A��!�͡�͍ɥ�ѽȤ����͕�̹���}��͡}Չ������Q�ɵ����I�ͽ�ٕ�A��!�͡�͍ɥ�ѽ��(����������������Q�ɵ����I�ͽ�ٕ�A��љ�ɵQ�ͭA����䤁���͕�̹���љ�ɵ}хͭ}�������Q�ɵ����I�ͽ�ٕ�A��љ�ɵQ�ͭA������(�������������������؁ѡɕ�������Ё������́ѡ������؀��A���ذĀ���܁Aɼ�(���������������х����хͭ}ѡɕ��̀��������ɕ؁�Ѐ����ఁ��͕�ٕ������ѥ�����(���������������хͬ���������}�ɼ����������(���������������͕�̹ѡɕ��}����ɽ�}���Ѐ�������(���������������͕�̹ѡɕ��}�}�ɼ��������(���������������͕�̹ѡɕ��}хͭ}ѡɕ��̀�������(���������������͕�̹ѡɕ��}��ѕ�}���}���}��ф��������(���������������͕�̹ѡɕ��}�ѥ�����є��(���������������͕�̹ѡɕ��}���}��ѥٔ�����Ɉ�(���������������͕�̹ѡɕ��}��Ѐ����Ɍ�(���������������͕�̹ѡɕ��}ͥ销���Ր��(���������������͕�̹ѡɕ��}齹�}�������}ͥ销���ݐ��(���������������͕�̹ѡɕ��}����}��}��}ɕ�ͽ�����͈��(���������������͕�̹ѡɕ��}����}��}��������͈��(���������������͕�̹ѡɕ��}����}��}��������͈��(���������������͕�̹ѡɕ��}����}��}�Չ��������͌��(�����������(������������Q�ɵ����I�ͽ�ٕ�Aɽ�Q�ͭ=��͕Ф��(���������������͕�̹�ɽ�}хͬ��Q�ɵ����I�ͽ�ٕ�Aɽ�Q�ͭ=��͕��(���������(������������Q�ɵ����I�ͽ�ٕ�Q�ɕ��QI==����̤��(���������������͕�̹ѡɕ��}�}�ɼ��TerminusResolvedThreadTROOffset;
        }
        if\�Z[�\ԙ\���Y�XY��\��ٙ��]
Hٙ��]˝�XYܛ��\��H\�Z[�\ԙ\���Y�XY��\��ٙ��]B�Y�
\�Z[�\ԙ\���Y\���\�Y�YSٙ��]
Hٙ��]˝\����\�YܙY�[ۗ��YHB�\�Z[�\ԙ\���Y\���\�Y�YSٙ��]B��]\��	�ٙ��]�B�Y�
\��]OHԕ�[ԙ[[�P�[\��]�M�TۙLM�H�]X�\�]��ۘ�W�ۘ�N�]X�ԕ�[ԙ[[�P�[ٙ��]�ٙ��]�\�]��ۘ�J	�ۘ�K�ʂ�
�TۙLM����M�
LNY�X�H�KX�]�JK�\�H[��ܜ�\�B�
����H^X�TۙLM���\��[�X�K��HN�TۙLM���
��\��Y\�X�N��
�[������������L��
�Y�\��\�ܚ\܈�����������
�]�ܛW�\����X�H��������L�L��
�]���X�H�L�
�����\��͎�
��XY\��^�
��XYܛ�N�\����
�ٙ��]�H�ԕ�[ԙ[[�P�[ٙ��]̍�MM�LL�ٙ��]˘[���HRS�������������L�
Nٙ��]˜Y�\��\�ܚ\܈HRS��������������
Nٙ��]˜]�ܛW�\����X�HHRS������������L�L�
Nٙ��]˜���ܛ��XܙYH�ٙ��]˜���ۘ[YHHM�ٙ��]˜����\��HL�ٙ��]˜����Y�\��[��HLٙ��]˝\���^���X\�HH�Mٙ��]˝\����\�YܙY�[ۗ��YHH�N�ٙ��]˝\���]$\�X�HH�Lٙ��]˝�XY�\����XY�Hٙ��]˝�XY����HNٙ��]˝�XY��۝���ܝHٙ��]˝�XY�]]^����]�]HH�ٙ��]˝�XY��YH�ٙ��]˝�XY�XX��^����ܙX\�ۈH؎ٙ��]˝�XY�XX��^��\HHؘ�ٙ��]˝�XY�XX��^����HH��ٙ��]˝�XY�XX��^���X���HH��ٙ��]˝�XY�\��X�]�HH��ٙ��]˝�XY�\�H�ٙ��]˝�XY��^�HH��ٙ��]˝�XYޛۙW�[[Y[���^�HH�JNY�
\�Z[�\ԙ\���Y[���Hٙ��]˘[���H\�Z[�\ԙ\���Y[���B�Y�
\�Z[�\ԙ\���YY\�\�ܚ\܊Hٙ��]˜Y�\��\�ܚ\܈H\�Z[�\ԙ\���YY\�\�ܚ\܎B�Y�
\�Z[�\ԙ\���Y]�ܛU\���X�JHٙ��]˜]�ܛW�\����X�HH\�Z[�\ԙ\���Y]�ܛU\���X�NB�Y�
\�Z[�\ԙ\���Y���\��ٙ��]
Hٙ��]˜����\��H\�Z[�\ԙ\���Y���\��ٙ��]B�Y�
\�Z[�\ԙ\���Y�XY��ٙ��]
Hٙ��]˝�XY����H\�Z[�\ԙ\���Y�XY��ٙ�]�B�Y�
\�Z[�\ԙ\���Y�XY��\��ٙ��]
Hٙ��]˝�XYܛ��\��H\�Z[�\ԙ\���Y�XY��\��ٙ��]B�Y�
\�Z[�\ԙ\���Y\���\�Y�YSٙ��]
Hٙ��]˝\����\�YܙY�[ۗ��YHB�\�Z[�\ԙ\���Y\���\�Y�YSٙ��]B��]\��	�ٙ��]�B��]\���SB��ʈ^\�[���[�]\�\�H��Y�\��[و[�\�X�[Y[X�\��ܛ\ˈ
��Y�[�H�ԕ�[ԙ[[�P�[ٙ��]��\��[��

�ԕ�[ԙ[[�P�[ٙ��]ћܐ�\��[�\��]

JB���[�Y�