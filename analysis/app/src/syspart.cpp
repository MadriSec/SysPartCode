#include<queue>
#include<climits> //For INT_MIN
#include <chrono> 
using namespace std::chrono; 


#include "syspart.h"
#include "loopanalysis.h"
//#include "dominance.h"
#include "pass/findsyscalls.h"
#include "conductor/interface.h"
#include "elf/elfdynamic.h"
#include "analysis/usedef.h"
#include "chunk/dump.h"
#include "analysis/walker.h"
#include "operation/find2.h"
#include "nonreturnAnalysis.h"
//#include "indirectcallanalysis.h"
/************************************************
	INITIALIZATION AND GENERAL FUNCTIONALITIES
*************************************************/

void Syspart::setStartFunc(Function *func)
{
	this->start_func = func;
}

void Syspart::setStartFuncFile(string file)
{
	this->startFuncFile = file;
}

void Syspart::setProgram(Program *program)
{
	this->program = program;
}

void Syspart::setConductorSetup(ConductorSetup *setup)
{
    this->setup = setup;
}
/* findFunctionByAddress() and findFunctionByName() can give inaccurate results
   if there are functions of the same address or functions of the same name respectively
*/

/* Given an address, find the function that is stored in that address */
Function* Syspart::findFunctionByAddress(address_t addr)
{
        Function *f=NULL;
        for(auto module : CIter::children(program))
        {
            for(auto func : CIter::functions(module))
            {
                    if(func->getAddress() == addr)
                    {
                        f = func;
                        break;
                    }
            }
        }
        return f;
}

/* Given a string, find the function whose name equals that string */

Function* Syspart::findFunctionByName(string fname)
{
    Function* f = NULL;
    for(auto module : CIter::children(program))
    {
        for(auto func : CIter::functions(module))
        {
                if(func->getName() == fname || func->hasName(fname))
                {
                    f = func;
                    break;
            }
        }
    }
    return f;

}

Function* Syspart::resolveFunctionSpec(const std::string& spec)
{
    if(spec.size() >= 2 && spec[0] == '0' && (spec[1] == 'x' || spec[1] == 'X'))
    {
        if(spec.size() == 2)
        {
            std::cerr << "Error: invalid hex address '" << spec << "'\n";
            return nullptr;
        }
        char* endPtr = nullptr;
        errno = 0;
        unsigned long long val = std::strtoull(spec.c_str(), &endPtr, 16);
        if(errno != 0 || endPtr == nullptr || *endPtr != '\0')
        {
            std::cerr << "Error: invalid hex address '" << spec << "'\n";
            return nullptr;
        }
        return findFunctionByAddress(static_cast<address_t>(val));
    }

    // Prefer executable module on name match so application symbols are not shadowed.
    for(auto module : CIter::children(program))
    {
        if(module->getName() != "module-(executable)")
            continue;
        for(auto func : CIter::functions(module))
        {
            if(func->getName() == spec || func->hasName(spec))
                return func;
        }
    }
    for(auto module : CIter::children(program))
    {
        if(module->getName() == "module-(executable)")
            continue;
        for(auto func : CIter::functions(module))
        {
            if(func->getName() == spec || func->hasName(spec))
                return func;
        }
    }
    return nullptr;
}

Module* Syspart::resolveModule(const std::string& name)
{
    std::vector<Module*> exactMatches;
    std::vector<Module*> subMatches;
    for(auto module : CIter::children(program))
    {
        const std::string modName = module->getName();
        std::string stripped = modName;
        const std::string prefix = "module-";
        if(stripped.rfind(prefix, 0) == 0)
            stripped = stripped.substr(prefix.size());

        if(modName == name || stripped == name)
        {
            exactMatches.push_back(module);
        }
        else if(modName.find(name) != std::string::npos)
        {
            subMatches.push_back(module);
        }
    }

    if(exactMatches.size() == 1)
        return exactMatches[0];
    if(exactMatches.size() > 1)
    {
        std::cerr << "Error: ambiguous module '" << name << "'; matches:\n";
        for(auto* m : exactMatches)
            std::cerr << "  " << m->getName() << "\n";
        return nullptr;
    }
    if(subMatches.size() == 1)
        return subMatches[0];
    if(subMatches.size() > 1)
    {
        std::cerr << "Error: ambiguous module '" << name << "'; matches:\n";
        for(auto* m : subMatches)
            std::cerr << "  " << m->getName() << "\n";
        return nullptr;
    }

    std::cerr << "Error: module '" << name << "' not found. Available modules:\n";
    for(auto module : CIter::children(program))
        std::cerr << "  " << module->getName() << "\n";
    return nullptr;
}

Function* Syspart::resolveDlPresetFunction(const std::string& baseName)
{
    auto scoreCandidate = [&](Function* f) -> int {
        const std::string fname = f->getName();
        int baseScore = 0;
        if(fname == baseName)
            baseScore = 30;
        else if(fname.rfind(baseName + "@@", 0) == 0)
            baseScore = 25;
        else if(fname.rfind(baseName + "@", 0) == 0)
            baseScore = 15;
        else if(f->hasName(baseName))
            baseScore = 10;
        else
            return 0;

        // Strongly prefer symbols actually present in the constructed FCG.
        if(ip_callgraph.nodeMap.find(f) != ip_callgraph.nodeMap.end())
            baseScore += 100;

        Module* mod = static_cast<Module*>(f->getParent()->getParent());
        if(mod == program->getLibc() || mod->getName().find("libdl") != std::string::npos)
            baseScore += 5;
        return baseScore;
    };

    Function* best = nullptr;
    int bestScore = 0;
    for(auto module : CIter::children(program))
    {
        for(auto func : CIter::functions(module))
        {
            int sc = scoreCandidate(func);
            if(sc > bestScore)
            {
                bestScore = sc;
                best = func;
            }
        }
    }
    return best;
}

/*********************************

	SYSTEM CALL RELATED METHODS
	
**********************************/

void Syspart::populateDefaultSyscalls()
{
	system_calls = {{0,"read"}, {1,"write"}, {2,"open"}, {3,"close"}, {4,"stat"}, {5,"fstat"}, {6,"lstat"}, {7,"poll"}, {8,"lseek"}, {9,"mmap"}, {10,"mprotect"}, {11,"munmap"}, {12,"brk"}, {13,"rt_sigaction"}, {14,"rt_sigprocmask"}, {15,"rt_sigreturn"}, {16,"ioctl"}, {17,"pread64"}, {18,"pwrite64"}, {19,"readv"}, {20,"writev"}, {21,"access"}, {22,"pipe"}, {23,"select"}, {24,"sched_yield"}, {25,"mremap"}, {26,"msync"}, {27,"mincore"}, {28,"madvise"}, {29,"shmget"}, {30,"shmat"}, {31,"shmctl"}, {32,"dup"}, {33,"dup2"}, {34,"pause"}, {35,"nanosleep"}, {36,"getitimer"}, {37,"alarm"}, {38,"setitimer"}, {39,"getpid"}, {40,"sendfile"}, {41,"socket"}, {42,"connect"}, {43,"accept"}, {44,"sendto"}, {45,"recvfrom"}, {46,"sendmsg"}, {47,"recvmsg"}, {48,"shutdown"}, {49,"bind"}, {50,"listen"}, {51,"getsockname"}, {52,"getpeername"}, {53,"socketpair"}, {54,"setsockopt"}, {55,"getsockopt"}, {56,"clone"}, {57,"fork"}, {58,"vfork"}, {59,"execve"}, {60,"exit"}, {61,"wait4"}, {62,"kill"}, {63,"uname"}, {64,"semget"}, {65,"semop"}, {66,"semctl"}, {67,"shmdt"}, {68,"msgget"}, {69,"msgsnd"}, {70,"msgrcv"}, {71,"msgctl"}, {72,"fcntl"}, {73,"flock"}, {74,"fsync"}, {75,"fdatasync"}, {76,"truncate"}, {77,"ftruncate"}, {78,"getdents"}, {79,"getcwd"}, {80,"chdir"}, {81,"fchdir"}, {82,"rename"}, {83,"mkdir"}, {84,"rmdir"}, {85,"creat"}, {86,"link"}, {87,"unlink"}, {88,"symlink"}, {89,"readlink"}, {90,"chmod"}, {91,"fchmod"}, {92,"chown"}, {93,"fchown"}, {94,"lchown"}, {95,"umask"}, {96,"gettimeofday"}, {97,"getrlimit"}, {98,"getrusage"}, {99,"sysinfo"}, {100,"times"}, {101,"ptrace"}, {102,"getuid"}, {103,"syslog"}, {104,"getgid"}, {105,"setuid"}, {106,"setgid"}, {107,"geteuid"}, {108,"getegid"}, {109,"setpgid"}, {110,"getppid"}, {111,"getpgrp"}, {112,"setsid"}, {113,"setreuid"}, {114,"setregid"}, {115,"getgroups"}, {116,"setgroups"}, {117,"setresuid"}, {118,"getresuid"}, {119,"setresgid"}, {120,"getresgid"}, {121,"getpgid"}, {122,"setfsuid"}, {123,"setfsgid"}, {124,"getsid"}, {125,"capget"}, {126,"capset"}, {127,"rt_sigpending"}, {128,"rt_sigtimedwait"}, {129,"rt_sigqueueinfo"}, {130,"rt_sigsuspend"}, {131,"sigaltstack"}, {132,"utime"}, {133,"mknod"}, {134,"uselib"}, {135,"personality"}, {136,"ustat"}, {137,"statfs"}, {138,"fstatfs"}, {139,"sysfs"}, {140,"getpriority"}, {141,"setpriority"}, {142,"sched_setparam"}, {143,"sched_getparam"}, {144,"sched_setscheduler"}, {145,"sched_getscheduler"}, {146,"sched_get_priority_max"}, {147,"sched_get_priority_min"}, {148,"sched_rr_get_interval"}, {149,"mlock"}, {150,"munlock"}, {151,"mlockall"}, {152,"munlockall"}, {153,"vhangup"}, {154,"modify_ldt"}, {155,"pivot_root"}, {156,"_sysctl"}, {157,"prctl"}, {158,"arch_prctl"}, {159,"adjtimex"}, {160,"setrlimit"}, {161,"chroot"}, {162,"sync"}, {163,"acct"}, {164,"settimeofday"}, {165,"mount"}, {166,"umount2"}, {167,"swapon"}, {168,"swapoff"}, {169,"reboot"}, {170,"sethostname"}, {171,"setdomainname"}, {172,"iopl"}, {173,"ioperm"}, {174,"create_module"}, {175,"init_module"}, {176,"delete_module"}, {177,"get_kernel_syms"}, {178,"query_module"}, {179,"quotactl"}, {180,"nfsservctl"}, {181,"getpmsg"}, {182,"putpmsg"}, {183,"afs_syscall"}, {184,"tuxcall"}, {185,"security"}, {186,"gettid"}, {187,"readahead"}, {188,"setxattr"}, {189,"lsetxattr"}, {190,"fsetxattr"}, {191,"getxattr"}, {192,"lgetxattr"}, {193,"fgetxattr"}, {194,"listxattr"}, {195,"llistxattr"}, {196,"flistxattr"}, {197,"removexattr"}, {198,"lremovexattr"}, {199,"fremovexattr"}, {200,"tkill"}, {201,"time"}, {202,"futex"}, {203,"sched_setaffinity"}, {204,"sched_getaffinity"}, {205,"set_thread_area"}, {206,"io_setup"}, {207,"io_destroy"}, {208,"io_getevents"}, {209,"io_submit"}, {210,"io_cancel"}, {211,"get_thread_area"}, {212,"lookup_dcookie"}, {213,"epoll_create"}, {214,"epoll_ctl_old"}, {215,"epoll_wait_old"}, {216,"remap_file_pages"}, {217,"getdents64"}, {218,"set_tid_address"}, {219,"restart_syscall"}, {220,"semtimedop"}, {221,"fadvise64"}, {222,"timer_create"}, {223,"timer_settime"}, {224,"timer_gettime"}, {225,"timer_getoverrun"}, {226,"timer_delete"}, {227,"clock_settime"}, {228,"clock_gettime"}, {229,"clock_getres"}, {230,"clock_nanosleep"}, {231,"exit_group"}, {232,"epoll_wait"}, {233,"epoll_ctl"}, {234,"tgkill"}, {235,"utimes"}, {236,"vserver"}, {237,"mbind"}, {238,"set_mempolicy"}, {239,"get_mempolicy"}, {240,"mq_open"}, {241,"mq_unlink"}, {242,"mq_timedsend"}, {243,"mq_timedreceive"}, {244,"mq_notify"}, {245,"mq_getsetattr"}, {246,"kexec_load"}, {247,"waitid"}, {248,"add_key"}, {249,"request_key"}, {250,"keyctl"}, {251,"ioprio_set"}, {252,"ioprio_get"}, {253,"inotify_init"}, {254,"inotify_add_watch"}, {255,"inotify_rm_watch"}, {256,"migrate_pages"}, {257,"openat"}, {258,"mkdirat"}, {259,"mknodat"}, {260,"fchownat"}, {261,"futimesat"}, {262,"newfstatat"}, {263,"unlinkat"}, {264,"renameat"}, {265,"linkat"}, {266,"symlinkat"}, {267,"readlinkat"}, {268,"fchmodat"}, {269,"faccessat"}, {270,"pselect6"}, {271,"ppoll"}, {272,"unshare"}, {273,"set_robust_list"}, {274,"get_robust_list"}, {275,"splice"}, {276,"tee"}, {277,"sync_file_range"}, {278,"vmsplice"}, {279,"move_pages"}, {280,"utimensat"}, {281,"epoll_pwait"}, {282,"signalfd"}, {283,"timerfd_create"}, {284,"eventfd"}, {285,"fallocate"}, {286,"timerfd_settime"}, {287,"timerfd_gettime"}, {288,"accept4"}, {289,"signalfd4"}, {290,"eventfd2"}, {291,"epoll_create1"}, {292,"dup3"}, {293,"pipe2"}, {294,"inotify_init1"}, {295,"preadv"}, {296,"pwritev"}, {297,"rt_tgsigqueueinfo"}, {298,"perf_event_open"}, {299,"recvmmsg"}, {300,"fanotify_init"}, {301,"fanotify_mark"}, {302,"prlimit64"}, {303,"name_to_handle_at"}, {304,"open_by_handle_at"}, {305,"clock_adjtime"}, {306,"syncfs"}, {307,"sendmmsg"}, {308,"setns"}, {309,"getcpu"}, {310,"process_vm_readv"}, {311,"process_vm_writev"}, {312,"kcmp"}, {313,"finit_module"}, {314,"sched_setattr"}, {315,"sched_getattr"}, {316,"renameat2"}, {317,"seccomp"}, {318,"getrandom"}, {319,"memfd_create"}, {320,"kexec_file_load"}, {321,"bpf"}, {322,"execveat"}, {323,"userfaultfd"}, {324,"membarrier"}, {325,"mlock2"}, {326,"copy_file_range"}, {327,"preadv2"}, {328,"pwritev2"}, {329,"pkey_mprotect"}, {330,"pkey_alloc"}, {331,"pkey_free"}, {332,"statx"}, {333,"io_pgetevents"}, {334,"rseq"}, {424,"pidfd_send_signal"}, {425,"io_uring_setup"}, {426,"io_uring_enter"}, {427,"io_uring_register"}, {428,"open_tree"}, {429,"move_mount"}, {430,"fsopen"}, {431,"fsconfig"}, {432,"fsmount"}, {433,"fspick"}, {434,"pidfd_open"}, {435,"clone3"}, {512,"rt_sigaction"}, {513,"rt_sigreturn"}, {514,"ioctl"}, {515,"readv"}, {516,"writev"}, {517,"recvfrom"}, {518,"sendmsg"}, {519,"recvmsg"}, {520,"execve"}, {521,"ptrace"}, {522,"rt_sigpending"}, {523,"rt_sigtimedwait"}, {524,"rt_sigqueueinfo"}, {525,"sigaltstack"}, {526,"timer_create"}, {527,"mq_notify"}, {528,"kexec_load"}, {529,"waitid"}, {530,"set_robust_list"}, {531,"get_robust_list"}, {532,"vmsplice"}, {533,"move_pages"}, {534,"preadv"}, {535,"pwritev"}, {536,"rt_tgsigqueueinfo"}, {537,"recvmmsg"}, {538,"sendmmsg"}, {539,"process_vm_readv"}, {540,"process_vm_writev"}, {541,"setsockopt"}, {542,"getsockopt"}, {543,"io_setup"}, {544,"io_submit"}, {545,"execveat"}, {546,"preadv2"}, {547,"pwritev2"}};
}

bool Syspart::populateFromHeaders()
{
	auto isNumber = [](const std::string& s) -> bool
	{
		if(s.empty())
		{
			return false;
		}
		for(char c : s)
		{
			if(!std::isdigit(c))
			{
				return false;
			}
		}
		return true;
	};

	auto processLine = [&](const std::string& line) 
	{
        	std::stringstream ss(line);
	        std::string first, second, third;

	        if (ss >> first >> second >> third) 
		{
	            const std::string syscallPrefix = "__NR_";

        	    if (first == "#define" && second.rfind(syscallPrefix, 0) == 0 && isNumber(third)) 
		    {
	                std::string syscallName = second.substr(syscallPrefix.length());
        	        system_calls[std::stoi(third)] = syscallName;
            	    }
        	}
    	}; 


	//First read /usr/include/asm-generic/unistd.h
	std::ifstream inputFile1("/usr/include/asm-generic/unistd.h");
	if(inputFile1.is_open())
	{
		std::string currentLine;
		while (std::getline(inputFile1, currentLine))
		{
			processLine(currentLine);
		}
	}
	//Read /usr/include/x86_64-linux-gnu/asm/unistd_64.h		
	std::ifstream inputFile2("/usr/include/x86_64-linux-gnu/asm/unistd_64.h");
	if(inputFile2.is_open())
	{
		std::string currentLine;
		while(std::getline(inputFile2, currentLine))
		{
			processLine(currentLine);
		}
	}
	return !system_calls.empty();
}

void Syspart::populateSyscallMap()
{
	if(!populateFromHeaders())
		populateDefaultSyscalls();
}


Syspart::SysNode* Syspart::getSysNode(Function *f)
{
	if(f == NULL)
		return NULL;
	auto node_it = ip_callgraph.nodeMap.find(f);
	if(node_it != ip_callgraph.nodeMap.end())
	{
		auto it = syscall_mapping.find(node_it->second);
		if(it != syscall_mapping.end())
			return it->second;
	}
	return NULL;
}

set<int> Syspart::getSyscalls(SysNode* sysnode)
{
    set<int> total;
    if(sysnode == NULL)
        return total;
    for(int i : sysnode->direct_syscalls)
        total.insert(i);
    for(int i : sysnode->derived_syscalls)
        total.insert(i);
    auto it = sysnode->syscall_info.find(sysnode);
    if(it != sysnode->syscall_info.end())
    {
        const auto& bs = it->second;
        for(size_t i = 0; i < bs.size(); ++i)
        {
            if(bs[i])
                total.insert(static_cast<int>(i));
        }
    }
    return total;
}

void Syspart::findDirectSyscallsOfModule(Module* m)
{
    for(auto f : CIter::functions(m))
    {

        FindSyscalls findSyscalls;
        f->accept(&findSyscalls);
        //cout<<f->getName()<<endl;
        auto list = findSyscalls.getNumberMap();
           
        for(auto kv : list)
        {
            auto syscallValues = kv.second;
            for(auto value : syscallValues)
            {
		cout<<f->getName()<<" "<<m->getName()<<" " <<system_calls[value]<<" "<<value<<"\n";
            }
        }
    }
}

void Syspart::printDirectSyscalls()
{
    for(auto m : CIter::children(program))
    {	    
    	for(auto f : CIter::functions(m))
    	{
	        FindSyscalls findSyscalls;
        	f->accept(&findSyscalls);
        	auto list = findSyscalls.getNumberMap();

	        for(auto kv : list)
        	{
	            auto syscallValues = kv.second;
        	    for(auto value : syscallValues)
            	    {
	                cout<<f->getName()<<" "<<std::hex<<f->getAddress()<<" "<<m->getName()<<" " <<system_calls[value]<<" "<<std::dec<<value<<"\n";
        	    }
        	}
    	}
    }
}

void Syspart::printAllFunctions()
{
	for(auto m : CIter::children(program))
	{
		for(auto f : CIter::functions(m))
		{
			cout<<f->getName()<<" "<<std::hex<<f->getAddress()<<" "<<m->getName()<<endl;
		}
	}
}

void Syspart::findCallGraphOfModule(Module* m)
{
    ip_callgraph.setProgram(program); 
    for(auto f : CIter::functions(m)    )
    {
        ip_callgraph.addFunctionRoot(f);
    }
    ip_callgraph.setIcanalysis(true);

    ip_callgraph.generate();
    finiFuncs = ip_callgraph.getFiniFuncs();
    ip_callgraph.printDirectEdges();
    auto gl = ip_callgraph.getGlobalATList();
    for(auto g : gl)
    {
        cout<<g->getName()<<"\t"<<std::hex<<g->getAddress()<<"\t"<<g->getParent()->getParent()->getName()<<endl;
    }
    cout<<"#GLOBAL AT LIST : "<<std::dec<<gl.size()<<endl;
    for(auto f : ip_callgraph.nodeMap)
        {
            getSyscallInfo(f.first);
        }
    int count=0;
    cout<<"SRC_FN_NAME \t SRC_FN_ADDR \t SRC_FN_MODULE \t SRC_INSTR_ADDR \t AT_FN_NAME \t AT_FN_ADDR \t AT_FN_MODULE ";
    for(auto i : ip_callgraph.nodeMap)
    {
        auto node = i.second;
        auto atlist = node->getATList();
        for(auto at: atlist)
        {
            count++;
            auto instr = at.first;
            for(auto at_set : at.second)
            {
                auto f = at_set->getFunction();
                cout<<(node->getFunction())->getName()<<"\t"<<std::hex<<(node->getFunction())->getAddress()<<"\t"<<(node->getFunction())->getParent()->getParent()->getName()<<"\t"<<instr<<"\t"<<f->getName()<<"\t"<<f->getAddress()<<"\t"<<f->getParent()->getParent()->getName()<<endl;
            }
        }
    }
    cout<<"#GLOBAL AT LIST : "<<count<<endl;
}

void Syspart::findDirectSyscalls()
{
	for(auto i : ip_callgraph.nodeMap)
	{
		auto f = i.first;
		auto ip_node = i.second;
		SysNode *s = new SysNode;
		//cout<<"Created node for "<<f->getName()<<endl;
		FindSyscalls findSyscalls;
    	f->accept(&findSyscalls);
        auto list = findSyscalls.getNumberMap();
        s->syscallMap = list;
        s->func = f;
        bitset<600> bs;   //initialized with zero;
        for(auto kv : list)
        {
            auto syscallValues = kv.second;
            for(auto value : syscallValues)
            {
                (s->direct_syscalls).insert(value);
                (s->all_syscalls).insert(value);
                if(value < bs.size())
                {
                    bs[value]=1;
                }
                auto iter = who_invokes_syscalls.find(value);
                if(iter == who_invokes_syscalls.end())
                {
                    vector<SysNode*> vec;
                    vec.push_back(s);
                    who_invokes_syscalls[value] = vec;
                }
                else
                {
                    auto vec = iter->second;
                    vec.push_back(s);
                    who_invokes_syscalls[value] = vec;
                }
            }
        }
        (s->syscall_info)[s] = bs;

        syscall_mapping[ip_node] = s;
    }
}

void Syspart::findDerivedSyscalls(Function* func)
{
    int complexity=0;
    for(auto w : who_invokes_syscalls)
    {
        int sysno = w.first;
        for(auto s : w.second)
        {
            stack<tuple<IPCallGraphNode*,IPCallGraphNode*>> st;
            auto ipnode_s = ip_callgraph.getNode(s->func);
            //cout<<"PROOF "<<s->func->getName()<<" "<<system_calls[sysno]<<" "<<sysno<<endl;
            if(ipnode_s == NULL)
                continue;
            tuple<IPCallGraphNode*,IPCallGraphNode*> tup1(ipnode_s,ipnode_s);
            st.push(tup1);
            set<IPCallGraphNode*> processed;
            while(!st.empty())
            {
                auto cur_tup = st.top();
                st.pop();
                IPCallGraphNode* cur;
                IPCallGraphNode* cur_child;
                tie(cur, cur_child) = cur_tup;
                if(processed.find(cur) != processed.end())
                    continue;
                //cout<<s->func->getName()<<" "<<cur->getFunction()->getName()<<" "<<system_calls[sysno]<<endl;
                complexity++;
                //cout<<complexity<<endl;
                processed.insert(cur);
                auto pp = cur->getParent();
                for(auto p : pp)
                {
                    tuple<IPCallGraphNode*,IPCallGraphNode*> tup2(p, cur);
                    st.push(tup2);
                }
                auto sys_node_iter = syscall_mapping.find(cur);
                if(sys_node_iter == syscall_mapping.end())
                    continue;
                auto sys_node = sys_node_iter->second;
                if(cur == cur_child)   //The function which invokes it directly
                {
                    continue;
                }
                (sys_node->derived_syscalls).insert(sysno);
                auto sys_child_iter = syscall_mapping.find(cur_child);
                if(sys_child_iter == syscall_mapping.end())
                    continue;
                auto sys_child = sys_child_iter->second;
                auto bitset_it = (sys_node->syscall_info).find(sys_child);
                if(bitset_it == (sys_node->syscall_info).end())
                {
                    string bs_string(600,'0');
                    bitset<600> bs(bs_string);
                    bs.set(sysno);
                    (sys_node->syscall_info)[sys_child] = bs;
                }
                else
                {
                    auto bs = bitset_it->second;
                    bs.set(sysno);
                    (sys_node->syscall_info)[sys_child] = bs;

                }

            }
        }
    }
}

void Syspart::printDisass(string fname)
{
        Function* func = NULL;
        if(fname.compare(0, 2, "0x") == 0)
        {
                address_t faddr = (address_t)stol(fname, NULL, 16);
                func = findFunctionByAddress(faddr);
        }
        else
        {
                func = findFunctionByName(fname);
        }
        if(func != NULL)
        {
                 cout<<"DISASSEMBLY OF "<<func->getName()<<endl;
                 ChunkDumper dump;
                 func->accept(&dump);
        }
        cout<<endl;
}


void Syspart::findDerived4()
{
	std::vector<IPCallGraphNode*> idToNode;
	std::vector<SysNode*> idToSysNode;
	std::unordered_map<IPCallGraphNode*, uint32_t> nodeToId;
	idToNode.reserve(ip_callgraph.nodeMap.size());
	idToSysNode.reserve(ip_callgraph.nodeMap.size());
	nodeToId.reserve(ip_callgraph.nodeMap.size());

	for(const auto& i : ip_callgraph.nodeMap)
	{
		auto cur_node = i.second;
		auto cur_iter = syscall_mapping.find(cur_node);
		if(cur_iter == syscall_mapping.end())
			continue;
		uint32_t id = static_cast<uint32_t>(idToNode.size());
		nodeToId[cur_node] = id;
		idToNode.push_back(cur_node);
		idToSysNode.push_back(cur_iter->second);
	}

	const uint32_t N = static_cast<uint32_t>(idToNode.size());
	if(N == 0)
		return;

	std::vector<std::bitset<600>> syscalls(N);
	for(uint32_t u = 0; u < N; ++u)
	{
		syscalls[u] = (idToSysNode[u]->syscall_info)[idToSysNode[u]];
	}

	const auto& allATListPtr = ip_callgraph.getAllATListPtr();
	std::vector<uint32_t> atIds;
	const auto& allATNodes = ip_callgraph.getAllATNodes();
	atIds.reserve(allATNodes.size());
	for(auto* atNode : allATNodes)
	{
		auto it = nodeToId.find(atNode);
		if(it != nodeToId.end())
		{
			atIds.push_back(it->second);
		}
	}

	std::vector<uint8_t> hasAllAT(N, 0);
	std::vector<std::vector<uint32_t>> adj(N);
	for(uint32_t u = 0; u < N; ++u)
	{
		auto* cur_node = idToNode[u];
		auto& targets = adj[u];
		for(const auto& c : cur_node->getDirectChildrenRef())
		{
			for(auto* child : *(c.second))
			{
				auto it = nodeToId.find(child);
				if(it != nodeToId.end())
				{
					targets.push_back(it->second);
				}
			}
		}
		for(const auto& c : cur_node->getIndirectChildrenRef())
		{
			if(allATListPtr && c.second == allATListPtr)
			{
				hasAllAT[u] = 1;
				continue;
			}
			for(auto* child : *(c.second))
			{
				auto it = nodeToId.find(child);
				if(it != nodeToId.end())
				{
					targets.push_back(it->second);
				}
			}
		}
		if(targets.size() > 1)
		{
			std::sort(targets.begin(), targets.end());
			targets.erase(std::unique(targets.begin(), targets.end()), targets.end());
		}
	}

	bool changed_in_pass = true;

	while(changed_in_pass)
	{
		changed_in_pass = false;

		std::bitset<600> at_union;
		for(uint32_t at_id : atIds)
		{
			at_union |= syscalls[at_id];
		}

		for(uint32_t u = 0; u < N; ++u)
		{
			std::bitset<600> current_syscalls = syscalls[u];
			if(hasAllAT[u])
			{
				current_syscalls |= at_union;
			}
			for(uint32_t v : adj[u])
			{
				current_syscalls |= syscalls[v];
			}
			if(current_syscalls != syscalls[u])
			{
				syscalls[u] = current_syscalls;
				changed_in_pass = true;
			}
		}
	}

	for(uint32_t u = 0; u < N; ++u)
	{
		(idToSysNode[u]->syscall_info)[idToSysNode[u]] = syscalls[u];
	}
}

set<int> Syspart::getSyscallsofFini()
{
    set<int> fini_syscalls;
    for(auto f : finiFuncs)
    {
        auto node = getSysNode(f);
        if(node == NULL)
            continue;
        auto sy = getSyscalls(node);
        fini_syscalls.insert(sy.begin(), sy.end());
    }
    return fini_syscalls;
}

set<int> Syspart::getSyscallsofInit()
{
    set<int> init_syscalls;
    for(auto f : initFuncs)
    {
        auto node = getSysNode(f);
        if(node == NULL)
            continue;
        for(auto d : node->direct_syscalls)
        {
            init_syscalls.insert(d);
        }
        for(auto d : node->derived_syscalls)
        {
            init_syscalls.insert(d);
        }
    }
    return init_syscalls;
}

void Syspart::getSyscallInfo(Function *func)
{
	auto sys_node = getSysNode(func);
	if(sys_node == NULL)
		return;
    int ndirect=0, nderived=0, ntotal=0;

    set<int> f_syscalls;
    cout<<"\nTotal syscalls of "<<func->getName()<<" : "<<std::dec << (getSyscalls(sys_node)).size()<<endl;
	cout<<"\nDirect : "<<func->getName()<<" : ";
	for(auto d : sys_node->direct_syscalls)
	{
        //cout<<"0x"<<std::hex<<d<<" ";
		cout<<system_calls[d]<<" ";
        f_syscalls.insert(d);
        ndirect++;
        
	}

	cout<<"\nDerived : "<<func->getName()<<" : ";
	for(auto d : sys_node->derived_syscalls)
	{
        //cout<<"0x"<<std::hex<<d<<" ";
		cout<<system_calls[d]<<" ";
        f_syscalls.insert(d);
        nderived++;
	}
    auto tot_syscalls = getSyscalls(sys_node);
    cout<<"\nTotal : "<<func->getName()<<" : ";
    for(auto t : tot_syscalls)
    {
        cout<<system_calls[t]<<" ";
    }
    cout<<endl;
    for(auto t : tot_syscalls)
    {
        cout<<t<<",";
    }
    cout<<endl;
    set<int> fini_syscalls = getSyscallsofFini();
    cout<<"\nTotal syscalls of fini section("<<fini_syscalls.size()<<") : "<<endl;;
    for(auto d : fini_syscalls)
    {
        cout<<system_calls[d]<<" ";
        f_syscalls.insert(d);
    }
    cout<<endl;

    cout<<"\nTotal syscalls of "<<func->getName()<<" including fini section("<<f_syscalls.size()<<") : "<<endl;
    for(auto d : f_syscalls)
    {
        cout<<system_calls[d]<<" ";
        ntotal++;
    }
    cout<<endl;

    set<int> init_syscalls = getSyscallsofInit();
    cout<<"\nTotal syscalls of init section("<<init_syscalls.size()<<") : "<<endl;;
    for(auto d : init_syscalls)
    {
        cout<<system_calls[d]<<" ";
        f_syscalls.insert(d);
    }
    cout<<endl;

     cout<<"\nTotal syscalls of "<<func->getName()<<" including fini and init section("<<f_syscalls.size()<<") : "<<endl;
    for(auto d : f_syscalls)
    {
        cout<<system_calls[d]<<" ";
        ntotal++;
    }
    cout<<endl;

    cout<<"SUMMARY "<<func->getName()<<" "<<func->getParent()->getParent()->getName()<<" "<<ndirect<<" "<<nderived<<" "<<ntotal<<endl;

}

bool Syspart::findFunctionsReachable(address_t addr, Function* func, string end)
{
    Block* start_bl=NULL;

    for(auto block : CIter::children(func))
    {
        for(auto instr : CIter::children(block))
        {
            if(instr->getAddress() == addr)
            {
                start_bl = block;
            }
        }
    } 

    if(start_bl == NULL)
    {
        return false;
    }
    stack<IPCallGraphNode*> stack_of_nodes;
    auto start_node = ip_callgraph.getNode(func);
    if(start_node == NULL)
    {
        return false;
    }
    const auto& direct_ch = start_node->getDirectChildrenRef();
    const auto& indirect_ch = start_node->getIndirectChildrenRef();
    ControlFlowGraph cfg(func);
    stack<Block*> block_stack;
    auto node = cfg.get(cfg.getIDFor(start_bl));
    for(auto& link : node->forwardLinks())
    {
        auto cflink = dynamic_cast<ControlFlowLink*>(&*link);
        auto dest_id = cflink->getTargetID();
        auto dest_bl = (cfg.get(dest_id))->getBlock();
        block_stack.push(dest_bl);
    }
    vector<Block*> visited;
    while(!block_stack.empty())
    {
        Block* bl = block_stack.top();
        visited.push_back(bl);
        block_stack.pop();
        for(auto instr : CIter::children(bl))
        {
            auto d_iter = direct_ch.find(instr->getAddress());
            if(d_iter != direct_ch.end())
            {
                for(auto ip : *(d_iter->second))
                {
                    stack_of_nodes.push(ip);
                    if(ip->getFunction()->getName() == end)
                    {
                        return true;
                    }
                }
            }

            auto ind_iter = indirect_ch.find(instr->getAddress());
            if(ind_iter != indirect_ch.end())
            {
                for(auto ip : *(ind_iter->second))
                {
                    stack_of_nodes.push(ip);
                    if(ip->getFunction()->getName() == end)
                    {
                        return true;
                    }
                }
            }
        }

        auto curNode = cfg.get(cfg.getIDFor(bl));
        for(auto& link : curNode->forwardLinks())
        {
            auto cflink = dynamic_cast<ControlFlowLink*>(&*link);
            auto dest_id = cflink->getTargetID();
            auto dest_bl = (cfg.get(dest_id))->getBlock();
            auto visited_iter = find(visited.begin(), visited.end(), dest_bl);
            if(visited_iter == visited.end())
                block_stack.push(dest_bl);
        }
    }
    stack_of_nodes_visited_nodes.push_back(start_node);
    while(!stack_of_nodes.empty())
    {
        auto cur_node = stack_of_nodes.top();
        stack_of_nodes.pop();
        auto is_visited = find(stack_of_nodes_visited_nodes.begin(), stack_of_nodes_visited_nodes.end(), cur_node);
        if(is_visited != stack_of_nodes_visited_nodes.end())
            continue;
        stack_of_nodes_visited_nodes.push_back(cur_node);
        auto children = cur_node->getAllCallTargets();
        for(auto ch : children)
        {
            if(ch->getFunction()->getName() == end)
            {
                return true;
            }
            stack_of_nodes.push(ch);
        }
    }
    return false;
}

set<int> Syspart::findSyscallsAccessible(address_t addr, Function* f)
{
    Block* start_bl=NULL;
    set<int> allsyscalls;
    for(auto block : CIter::children(f))
    {
        for(auto instr : CIter::children(block))
        {
            if(instr->getAddress() == addr)
            {
                start_bl = block;
            }
        }
    }
    if(start_bl == NULL)
        return allsyscalls;
    auto sysnode = getSysNode(f);
    auto ipnode_found = ip_callgraph.getNode(f);
    if(sysnode == NULL || ipnode_found == NULL)
    {
        return allsyscalls;
    }
    const auto& direct_ch = ipnode_found->getDirectChildrenRef();
    const auto& indirect_ch = ipnode_found->getIndirectChildrenRef();
    ControlFlowGraph cfg(f);
    stack<Block*> block_stack;

    auto node = cfg.get(cfg.getIDFor(start_bl));
    for(auto& link : node->forwardLinks())
    {
        auto cflink = dynamic_cast<ControlFlowLink*>(&*link);
        auto dest_id = cflink->getTargetID();
        auto dest_bl = (cfg.get(dest_id))->getBlock();
        block_stack.push(dest_bl);
    }
    vector<Block*> visited;
    
    while(!block_stack.empty())
    {
        Block* bl = block_stack.top();
        visited.push_back(bl);
        block_stack.pop();
        for(auto instr : CIter::children(bl))
        {
            partitionSize++;
            auto map_iter = (sysnode->syscallMap).find(instr);
            if(map_iter != (sysnode->syscallMap).end())
            {
                for(auto i :(map_iter)->second)
                {
                    allsyscalls.insert(i);
                }
            }

            auto d_iter = direct_ch.find(instr->getAddress());
            if(d_iter != direct_ch.end())
            {
                for(auto ip : *(d_iter->second))
                {
                    auto sy = syscall_mapping.find(ip);
                    if(sy == syscall_mapping.end())
                        continue;
                    auto sy_set = getSyscalls(sy->second);
                    allsyscalls.insert(sy_set.begin(), sy_set.end());
                    partitionFns.insert(ip->getFunction());
                }
            }

            auto ind_iter = indirect_ch.find(instr->getAddress());
            if(ind_iter != indirect_ch.end())
            {
                for(auto ip : *(ind_iter->second))
                {
                    auto sy = syscall_mapping.find(ip);
                    if(sy == syscall_mapping.end())
                        continue;
                    auto sy_set = getSyscalls(sy->second);
                    allsyscalls.insert(sy_set.begin(), sy_set.end());
                    partitionFns.insert(ip->getFunction());
                }
            }
        }
        auto curNode = cfg.get(cfg.getIDFor(bl));
        for(auto& link : curNode->forwardLinks())
        {
            auto cflink = dynamic_cast<ControlFlowLink*>(&*link);
            auto dest_id = cflink->getTargetID();
            auto dest_bl = (cfg.get(dest_id))->getBlock();
            auto visited_iter = find(visited.begin(), visited.end(), dest_bl);
            if(visited_iter == visited.end())
                block_stack.push(dest_bl);
        }
    }
    return allsyscalls;
}



/********************************************************

	METHODS THAT IMPLEMENT EXPERIMENTAL ANALYSIS

*********************************************************/


Function* Syspart::findRegDef(UDState* state, int reg, address_t &thread_func_addr)
{
    for(auto& s : state->getRegRef(reg)) 
    {
        if(auto def = s->getRegDef(reg)) 
        {
            //R0:  0 nodeType=5
            typedef TreePatternCapture<TreePatternTerminal<TreeNodeConstant>>ConstantValue;
            //R6:  %R0 nodeType=6
            typedef TreePatternCapture<TreePatternTerminal<TreeNodePhysicalRegister>>RegisterValue;
            //R0:  (+ %rip=0x749 -101) nodeType=7
            typedef TreePatternBinary<TreeNodeAddition,
            TreePatternCapture<TreePatternRegisterIs<X86_REG_RIP>>,
            TreePatternCapture<TreePatternTerminal<TreeNodeConstant>>> RIPValue;
            //R0:  (deref (+ %rip=0x749 -101)) nodeType=7
            typedef TreePatternUnary<TreeNodeDereference,
            TreePatternCapture<TreePatternBinary<TreeNodeAddition,
                    TreePatternCapture<TreePatternRegisterIs<X86_REG_RIP>>,
                    TreePatternCapture<TreePatternTerminal<TreeNodeConstant>>
                >>> RIPDerefValue;
            TreeCapture cap;
            auto state_instr = s->getInstruction();
            //cout<<"RDX defined in " << std::hex << state_instr->getAddress() <<endl;  
            
            if(auto li = dynamic_cast<LinkedInstruction *>(state_instr->getSemantic()))
            {               
                auto link = li->getLink();
                auto target = link->getTarget();
                if(auto func_target = dynamic_cast<Function *> (target))    
                {
                    //cout<<"Found Thread start function : "<<func_target->getName()<<endl;
                    thread_func_addr = func_target->getAddress();
                    return func_target;
                }
            }
                                   
            if(ConstantValue::matches(def, cap)) {
                    auto const_val = dynamic_cast<TreeNodeConstant *>(cap.get(0))->getValue();
                    //cout<<"\nConstant value encountered"<<const_val<<endl;
                    thread_func_addr = const_val;
                    return NULL;
            }
            else if(RegisterValue::matches(def, cap)) {
                auto reg1 = dynamic_cast<TreeNodePhysicalRegister *>(cap.get(0))->getRegister();
                return(findRegDef(s, reg1,thread_func_addr));
            }
            else if(RIPValue::matches(def, cap)) {             
                auto ripTree = dynamic_cast<TreeNodeRegisterRIP *>(cap.get(0));
                auto dispTree = dynamic_cast<TreeNodeConstant *>(cap.get(1));
                address_t addr = dispTree->getValue() + ripTree->getValue();
                thread_func_addr = addr;
                return NULL;
            }
            else if(RIPDerefValue::matches(def, cap)) 
            {
                TreeCapture cap1;
                if(RIPValue::matches(cap.get(0), cap1)) 
                {
                    auto ripTree = dynamic_cast<TreeNodeRegisterRIP *>(cap1.get(0));
                    auto dispTree = dynamic_cast<TreeNodeConstant *>(cap1.get(1));
                    address_t addr = dispTree->getValue() + ripTree->getValue();
                    thread_func_addr = addr;
                    return NULL;
                }
            }
            
        
}    }
    return NULL;
}
Function* Syspart::find_thread_function(Function* f, address_t addr, address_t &thread_func_addr)
{
    auto graph = new ControlFlowGraph(f);
    auto config = new UDConfiguration(graph);
    auto working = new UDRegMemWorkingSet(f, graph);
    auto usedef =  new UseDef(config, working);
    SccOrder order(graph);
    order.genFull(0);
    usedef->analyze(order.get());
    //TODO : Is there a function to directly get Instruction object, given the address?

    for(auto bl : CIter::children(f))
    {
        for(auto instr : CIter::children(bl))
        {
            //cout<<"\n"<<std::hex<<instr->getAddress()<<"\t"<<addr<<"\n";
            if(instr->getAddress() == addr)
            {
               //cout<<"\nReached here in "<<f->getName()<<"\n";
               InstrDumper instrDumper(instr->getAddress(), INT_MIN);
               auto state = working->getState(instr);
               auto reg = X86Register::convertToPhysical(X86_REG_RDX);
               return(findRegDef(state,reg,thread_func_addr));


            }
        }
    }
    return NULL;
}

set<Function*> Syspart::getThreadStartFunction()
{
    Function* found=NULL;
    set<Function*> found_funcs;
    for(auto i : ip_callgraph.nodeMap)
    {
        auto node = i.second;
        auto f = i.first;
        auto direct_ch = node->getDirectChildren();
        for(auto d : direct_ch)
        {
            auto addr = d.first;
            for(auto ch : *(d.second))
            {
                auto t_name = ch->getFunction()->getName();
                if(t_name.find("pthread_create") != string::npos)
                {
                    //cout<<"\nDirect at "<<std::hex<<addr<<endl;
                    address_t thread_func_addr;
                    found = find_thread_function(f, addr,thread_func_addr);
                    if(found == NULL)
                    {
                        found = findFunctionByAddress(thread_func_addr);
                        if(found != NULL)
                        {

                            found_funcs.insert(found);
                        }
                    }
                    else
                    {

                        found_funcs.insert(found);

                    }
                    break;
                }
            }

        }
        auto indirect_ch = node->getIndirectChildren();
        for(auto d : indirect_ch)
        {
            auto addr = d.first;
            for(auto ch : *(d.second))
            {
                auto t_name = ch->getFunction()->getName();
                if(t_name.find("pthread_create") != string::npos)
                {   
                    //cout<<"\nIndirect at "<<std::hex<<addr<<endl;
                    address_t thread_func_addr;
                    found = find_thread_function(f, addr,thread_func_addr);
                    if(found == NULL)
                    {
                        found = findFunctionByAddress(thread_func_addr);
                        if(found != NULL)
                        {
                            //cout<<"\nThread start function is : "<<found->getName()<<endl;
                            found_funcs.insert(found);
                        }
                    }
                    else
                    {
                        //cout<<"\nThread start function found : "<<found->getName()<<endl;
                        found_funcs.insert(found);

                    }
                    break;
                }
            }

        }
    }
    return found_funcs;
}

namespace {

void writeJsonString(std::ostream& out, const std::string& s)
{
    out.put('"');
    for(unsigned char c : s)
    {
        switch(c)
        {
            case '"':  out << "\\\""; break;
            case '\\': out << "\\\\"; break;
            case '\b': out << "\\b";  break;
            case '\f': out << "\\f";  break;
            case '\n': out << "\\n";  break;
            case '\r': out << "\\r";  break;
            case '\t': out << "\\t";  break;
            default:
                if(c < 0x20)
                {
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out << buf;
                }
                else
                {
                    out.put(static_cast<char>(c));
                }
                break;
        }
    }
    out.put('"');
}

void writeHexAddrJson(std::ostream& out, address_t addr)
{
    char buf[32];
    std::snprintf(buf, sizeof(buf), "\"0x%lx\"", static_cast<unsigned long>(addr));
    out << buf;
}

std::string trimLine(const std::string& s)
{
    size_t start = s.find_first_not_of(" \t\r\n");
    if(start == std::string::npos)
        return "";
    size_t end = s.find_last_not_of(" \t\r\n");
    return s.substr(start, end - start + 1);
}

std::string formatSyscallName(const std::map<int, std::string>& table, int sysno)
{
    auto it = table.find(sysno);
    if(it != table.end() && !it->second.empty())
        return it->second;
    return std::to_string(sysno);
}

size_t countFunctionInstructions(Function* f)
{
    size_t count = 0;
    for(auto bl : CIter::children(f))
    {
        for(auto instr : CIter::children(bl))
        {
            (void)instr;
            ++count;
        }
    }
    return count;
}

} // namespace

bool Syspart::buildCallGraph(const syspart_cli::AnalysisConfig& cfg, std::vector<Function*>& resolvedRoots)
{
    using syspart_cli::IndirectMode;
    using syspart_cli::RootMode;

    resolvedRoots.clear();

    switch(cfg.rootMode)
    {
        case RootMode::DefaultMain:
        {
            auto* f = resolveFunctionSpec("main");
            if(f == nullptr)
            {
                std::cerr << "Error: entry function 'main' not found "
                          << "(for stripped binaries or shared libraries, use --all-entries or --entry 0x<addr>)\n";
                return false;
            }
            resolvedRoots.push_back(f);
            break;
        }
        case RootMode::Entries:
        {
            for(const auto& spec : cfg.entries)
            {
                auto* f = resolveFunctionSpec(spec);
                if(f == nullptr)
                {
                    std::cerr << "Error: entry function '" << spec << "' not found\n";
                    return false;
                }
                resolvedRoots.push_back(f);
            }
            break;
        }
        case RootMode::EntryFile:
        {
            std::ifstream inputFile(cfg.entryFile);
            if(!inputFile.is_open())
            {
                std::cerr << "Error: could not open entry file '" << cfg.entryFile << "'\n";
                return false;
            }
            std::string rawLine;
            while(std::getline(inputFile, rawLine))
            {
                std::string line = trimLine(rawLine);
                if(line.empty() || line[0] == '#')
                    continue;
                auto* f = resolveFunctionSpec(line);
                if(f != nullptr)
                {
                    resolvedRoots.push_back(f);
                }
                else
                {
                    std::cerr << "Warning: entry function '" << line << "' not found (skipping)\n";
                }
            }
            if(resolvedRoots.empty())
            {
                std::cerr << "Error: no entry functions from '" << cfg.entryFile << "' were found in binary\n";
                return false;
            }
            break;
        }
        case RootMode::AllEntries:
        {
            for(auto module : CIter::children(program))
            {
                for(auto func : CIter::functions(module))
                {
                    resolvedRoots.push_back(func);
                }
            }
            if(resolvedRoots.empty())
            {
                std::cerr << "Error: binary contains no functions\n";
                return false;
            }
            break;
        }
        case RootMode::Module:
        {
            Module* mod = resolveModule(cfg.moduleName);
            if(mod == nullptr)
                return false;
            for(auto func : CIter::functions(mod))
            {
                resolvedRoots.push_back(func);
            }
            if(resolvedRoots.empty())
            {
                std::cerr << "Error: module '" << mod->getName() << "' contains no functions\n";
                return false;
            }
            break;
        }
    }

    ip_callgraph.setProgram(program);
    start_func = resolvedRoots[0];
    ip_callgraph.setRoot(resolvedRoots[0]);
    for(size_t i = 1; i < resolvedRoots.size(); ++i)
    {
        ip_callgraph.addFunctionRoot(resolvedRoots[i]);
    }

    if(cfg.resolveNss)
    {
        ip_callgraph.resolveNss(setup);
    }

    ip_callgraph.setIcanalysis(cfg.indirectMode == IndirectMode::Refine);
    if(cfg.indirectMode == IndirectMode::None)
    {
        ip_callgraph.generateDirectCallGraph();
    }
    else
    {
        ip_callgraph.generate();
    }

    if(cfg.resolveNss)
    {
        ip_callgraph.addNssEdges();
    }

    finiFuncs = ip_callgraph.getFiniFuncs();
    initFuncs = ip_callgraph.getInitFuncs();
    return true;
}

void Syspart::writeCallGraphJson(std::ostream& out, const syspart_cli::AnalysisConfig& cfg,
                                 const std::vector<Function*>& resolvedRoots, bool includeDirectSyscalls)
{
    auto start = high_resolution_clock::now();

    struct NodeEntry {
        Function* func;
        IPCallGraphNode* node;
        std::string moduleName;
        address_t addr;
        std::string name;
    };

    std::vector<NodeEntry> entries;
    entries.reserve(ip_callgraph.nodeMap.size());
    for(const auto& kv : ip_callgraph.nodeMap)
    {
        Function* f = kv.first;
        Module* mod = static_cast<Module*>(f->getParent()->getParent());
        entries.push_back({f, kv.second, mod->getName(), f->getAddress(), f->getName()});
    }

    std::sort(entries.begin(), entries.end(), [](const NodeEntry& a, const NodeEntry& b) {
        if(a.moduleName != b.moduleName) return a.moduleName < b.moduleName;
        if(a.addr != b.addr) return a.addr < b.addr;
        if(a.name != b.name) return a.name < b.name;
        return a.func < b.func;
    });

    std::unordered_map<IPCallGraphNode*, uint32_t> nodeToId;
    std::unordered_map<Function*, uint32_t> funcToId;
    nodeToId.reserve(entries.size());
    funcToId.reserve(entries.size());
    for(uint32_t id = 0; id < entries.size(); ++id)
    {
        nodeToId[entries[id].node] = id;
        funcToId[entries[id].func] = id;
    }

    std::vector<uint32_t> rootIds;
    rootIds.reserve(resolvedRoots.size());
    for(auto* rf : resolvedRoots)
    {
        auto it = funcToId.find(rf);
        if(it != funcToId.end())
            rootIds.push_back(it->second);
    }
    std::sort(rootIds.begin(), rootIds.end());
    rootIds.erase(std::unique(rootIds.begin(), rootIds.end()), rootIds.end());

    const auto& globalAT = ip_callgraph.getGlobalATList();
    std::vector<uint32_t> globalAtIds;
    globalAtIds.reserve(globalAT.size());
    for(auto* atf : globalAT)
    {
        auto it = funcToId.find(atf);
        if(it != funcToId.end())
            globalAtIds.push_back(it->second);
    }
    std::sort(globalAtIds.begin(), globalAtIds.end());

    out << "{\n";
    out << "  \"schema_version\": 1,\n";
    out << "  \"binary\": ";
    writeJsonString(out, cfg.binary);
    out << ",\n";
    out << "  \"indirect_mode\": ";
    writeJsonString(out, syspart_cli::indirectModeToString(cfg.indirectMode));
    out << ",\n";
    out << "  \"nss\": " << (cfg.resolveNss ? "true" : "false") << ",\n";

    out << "  \"roots\": [";
    for(size_t i = 0; i < rootIds.size(); ++i)
    {
        if(i > 0) out << ", ";
        out << rootIds[i];
    }
    out << "],\n";

    out << "  \"functions\": [\n";
    for(uint32_t id = 0; id < entries.size(); ++id)
    {
        const auto& e = entries[id];
        bool isAt = (globalAT.count(e.func) != 0);
        size_t instrCount = countFunctionInstructions(e.func);

        out << "    {\"id\": " << id << ", \"name\": ";
        writeJsonString(out, e.name);
        out << ", \"addr\": ";
        writeHexAddrJson(out, e.addr);
        out << ", \"module\": ";
        writeJsonString(out, e.moduleName);
        out << ", \"instr_count\": " << instrCount
            << ", \"is_at\": " << (isAt ? "true" : "false");

        if(includeDirectSyscalls)
        {
            out << ", \"direct_syscalls\": [";
            auto* sysNode = getSysNode(e.func);
            if(sysNode != nullptr)
            {
                bool first = true;
                for(int sysno : sysNode->direct_syscalls)
                {
                    if(!first) out << ", ";
                    first = false;
                    writeJsonString(out, formatSyscallName(system_calls, sysno));
                }
            }
            out << "]";
        }

        out << "}";
        if(id + 1 < entries.size()) out << ",";
        out << "\n";
    }
    out << "  ],\n";

    out << "  \"global_at\": [";
    for(size_t i = 0; i < globalAtIds.size(); ++i)
    {
        if(i > 0) out << ", ";
        out << globalAtIds[i];
    }
    out << "],\n";

    const auto& allATListPtr = ip_callgraph.getAllATListPtr();
    out << "  \"edges\": [\n";
    bool firstEdge = true;
    std::vector<uint32_t> calleeIds;
    for(uint32_t u = 0; u < entries.size(); ++u)
    {
        auto* node = entries[u].node;

        for(const auto& c : node->getDirectChildrenRef())
        {
            calleeIds.clear();
            for(auto* child : *(c.second))
            {
                auto it = nodeToId.find(child);
                if(it != nodeToId.end())
                    calleeIds.push_back(it->second);
            }
            std::sort(calleeIds.begin(), calleeIds.end());
            for(uint32_t v : calleeIds)
            {
                if(!firstEdge) out << ",\n";
                firstEdge = false;
                out << "    {\"caller\": " << u << ", \"callsite\": ";
                writeHexAddrJson(out, c.first);
                out << ", \"type\": \"DIRECT\", \"callee\": " << v << "}";
            }
        }

        for(const auto& c : node->getIndirectChildrenRef())
        {
            bool resolved = node->isIcallResolved(c.first);
            if(!resolved && allATListPtr && c.second == allATListPtr)
            {
                if(!firstEdge) out << ",\n";
                firstEdge = false;
                out << "    {\"caller\": " << u << ", \"callsite\": ";
                writeHexAddrJson(out, c.first);
                out << ", \"type\": \"INDIRECT\", \"target\": \"global_at\"}";
                continue;
            }

            const char* etype = resolved ? "INDIRECT_RESOLVED" : "INDIRECT";
            calleeIds.clear();
            for(auto* child : *(c.second))
            {
                auto it = nodeToId.find(child);
                if(it != nodeToId.end())
                    calleeIds.push_back(it->second);
            }
            std::sort(calleeIds.begin(), calleeIds.end());
            for(uint32_t v : calleeIds)
            {
                if(!firstEdge) out << ",\n";
                firstEdge = false;
                out << "    {\"caller\": " << u << ", \"callsite\": ";
                writeHexAddrJson(out, c.first);
                out << ", \"type\": \"" << etype << "\", \"callee\": " << v << "}";
            }
        }
    }
    if(!firstEdge) out << "\n";
    out << "  ]\n";
    out << "}\n";

    auto stop = high_resolution_clock::now();
    auto duration = duration_cast<seconds>(stop - start);
    std::cerr << "Write call graph JSON: " << std::dec << duration.count() << " seconds\n";
}

int Syspart::runCallgraph(std::ostream& out, const syspart_cli::AnalysisConfig& cfg)
{
    std::vector<Function*> resolvedRoots;
    if(!buildCallGraph(cfg, resolvedRoots))
        return 1;

    if(cfg.format == syspart_cli::OutputFormat::Json)
    {
        if(cfg.includeDirectSyscalls)
        {
            findDirectSyscalls();
        }
        writeCallGraphJson(out, cfg, resolvedRoots, cfg.includeDirectSyscalls);
    }
    else
    {
        ip_callgraph.printCallGraphWithCallsites(out);
    }
    return 0;
}

int Syspart::runSyscalls(std::ostream& out, const syspart_cli::AnalysisConfig& cfg)
{
    using syspart_cli::OutputFormat;
    using syspart_cli::RootMode;
    using syspart_cli::SyscallScope;

    if(cfg.syscallScope == SyscallScope::Direct)
    {
        Module* filterMod = nullptr;
        if(cfg.rootMode == RootMode::Module)
        {
            filterMod = resolveModule(cfg.moduleName);
            if(filterMod == nullptr)
                return 1;
        }

        std::unordered_set<Function*> filterFuncs;
        if(!cfg.queryFuncs.empty())
        {
            for(const auto& spec : cfg.queryFuncs)
            {
                auto* f = resolveFunctionSpec(spec);
                if(f == nullptr)
                {
                    std::cerr << "Error: function '" << spec << "' not found\n";
                    return 1;
                }
                filterFuncs.insert(f);
            }
        }

        if(cfg.format == OutputFormat::Json)
        {
            out << "{\n";
            out << "  \"schema_version\": 1,\n";
            out << "  \"binary\": ";
            writeJsonString(out, cfg.binary);
            out << ",\n";
            out << "  \"scope\": \"direct\",\n";
            out << "  \"syscalls\": [\n";
        }

        bool firstRecord = true;
        for(auto m : CIter::children(program))
        {
            if(filterMod != nullptr && m != filterMod)
                continue;
            for(auto f : CIter::functions(m))
            {
                if(!filterFuncs.empty() && filterFuncs.count(f) == 0)
                    continue;
                FindSyscalls findSyscalls;
                f->accept(&findSyscalls);
                auto list = findSyscalls.getNumberMap();
                for(const auto& kv : list)
                {
                    for(auto value : kv.second)
                    {
                        std::string name = formatSyscallName(system_calls, static_cast<int>(value));
                        if(cfg.format == OutputFormat::Text)
                        {
                            out << f->getName() << " " << std::hex << f->getAddress()
                                << " " << m->getName() << " " << name
                                << " " << std::dec << value << "\n";
                        }
                        else
                        {
                            if(!firstRecord) out << ",\n";
                            firstRecord = false;
                            out << "    {\"function\": ";
                            writeJsonString(out, f->getName());
                            out << ", \"addr\": ";
                            writeHexAddrJson(out, f->getAddress());
                            out << ", \"module\": ";
                            writeJsonString(out, m->getName());
                            out << ", \"name\": ";
                            writeJsonString(out, name);
                            out << ", \"number\": " << std::dec << value << "}";
                        }
                    }
                }
            }
        }

        if(cfg.format == OutputFormat::Json)
        {
            if(!firstRecord) out << "\n";
            out << "  ]\n";
            out << "}\n";
        }
        return 0;
    }

    std::vector<Function*> resolvedRoots;
    if(!buildCallGraph(cfg, resolvedRoots))
        return 1;

    findDirectSyscalls();

    auto start = high_resolution_clock::now();
    findDerived4();
    auto stop = high_resolution_clock::now();
    auto duration = duration_cast<seconds>(stop - start);
    std::cerr << "Derived syscalls generation: " << std::dec << duration.count() << " seconds\n";

    if(!saveCallGraphIfRequested(cfg, resolvedRoots, /*directSyscallsComputed=*/true))
        return 1;

    if(cfg.perFunction)
    {
        out << "{\n";
        bool firstMod = true;
        for(auto mod : CIter::children(program))
        {
            if(!firstMod) out << ",\n";
            firstMod = false;
            out << "  ";
            writeJsonString(out, mod->getName());
            out << ": {\n";

            bool firstFunc = true;
            for(auto f : CIter::functions(mod))
            {
                auto* sysNode = getSysNode(f);
                if(sysNode == nullptr)
                    continue;
                if(!firstFunc) out << ",\n";
                firstFunc = false;

                std::stringstream funcId;
                funcId << f->getName() << "@" << std::hex << f->getAddress();
                out << "    ";
                writeJsonString(out, funcId.str());
                out << ": {\n";

                out << "      \"direct_syscalls\": [";
                bool firstDirect = true;
                for(int d : sysNode->direct_syscalls)
                {
                    if(!firstDirect) out << ", ";
                    firstDirect = false;
                    writeJsonString(out, formatSyscallName(system_calls, d));
                }
                out << "],\n";

                out << "      \"reachable_syscalls\": [";
                const auto& bs = (sysNode->syscall_info)[sysNode];
                bool firstReach = true;
                for(size_t i = 0; i < bs.size(); ++i)
                {
                    if(bs[i])
                    {
                        if(!firstReach) out << ", ";
                        firstReach = false;
                        writeJsonString(out, formatSyscallName(system_calls, static_cast<int>(i)));
                    }
                }
                out << "]\n";
                out << "    }";
            }
            if(!firstFunc) out << "\n";
            out << "  }";
        }
        if(!firstMod) out << "\n";
        out << "}\n";
        return 0;
    }

    std::vector<Function*> targets;
    if(!cfg.queryFuncs.empty())
    {
        for(const auto& spec : cfg.queryFuncs)
        {
            auto* f = resolveFunctionSpec(spec);
            if(f == nullptr)
            {
                std::cerr << "Error: function '" << spec << "' not found\n";
                return 1;
            }
            targets.push_back(f);
        }
    }
    else
    {
        targets = resolvedRoots;
    }

    std::bitset<600> combined;
    start = high_resolution_clock::now();
    for(auto* st : targets)
    {
        auto* sysNode = getSysNode(st);
        if(sysNode == nullptr)
        {
            std::cerr << "Warning: function '" << st->getName() << "' is not reachable in the constructed FCG\n";
            continue;
        }
        combined |= (sysNode->syscall_info)[sysNode];
    }
    stop = high_resolution_clock::now();
    duration = duration_cast<seconds>(stop - start);
    std::cerr << "Combined syscalls generation: " << std::dec << duration.count() << " seconds\n";

    if(cfg.format == OutputFormat::Text)
    {
        for(size_t i = 0; i < combined.size(); ++i)
        {
            if(combined[i])
            {
                out << formatSyscallName(system_calls, static_cast<int>(i)) << "\n";
            }
        }
    }
    else
    {
        out << "{\n";
        out << "  \"schema_version\": 1,\n";
        out << "  \"binary\": ";
        writeJsonString(out, cfg.binary);
        out << ",\n";
        out << "  \"scope\": \"reachable\",\n";
        out << "  \"indirect_mode\": ";
        writeJsonString(out, syspart_cli::indirectModeToString(cfg.indirectMode));
        out << ",\n";
        out << "  \"nss\": " << (cfg.resolveNss ? "true" : "false") << ",\n";
        out << "  \"syscalls\": [";
        bool first = true;
        for(size_t i = 0; i < combined.size(); ++i)
        {
            if(combined[i])
            {
                if(!first) out << ", ";
                first = false;
                writeJsonString(out, formatSyscallName(system_calls, static_cast<int>(i)));
            }
        }
        out << "]\n";
        out << "}\n";
    }
    return 0;
}

bool Syspart::saveCallGraphIfRequested(const syspart_cli::AnalysisConfig& cfg,
                                       const std::vector<Function*>& resolvedRoots,
                                       bool directSyscallsComputed)
{
    if(cfg.saveCallgraphPath.empty())
        return true;

    std::ofstream cgFile(cfg.saveCallgraphPath);
    if(!cgFile.is_open())
    {
        std::cerr << "Error: cannot open '" << cfg.saveCallgraphPath << "' for writing\n";
        return false;
    }

    if(cfg.saveCallgraphFormat == syspart_cli::OutputFormat::Json)
    {
        if(cfg.saveCallgraphDirectSyscalls && !directSyscallsComputed)
        {
            findDirectSyscalls();
        }
        writeCallGraphJson(cgFile, cfg, resolvedRoots, cfg.saveCallgraphDirectSyscalls);
    }
    else
    {
        ip_callgraph.printCallGraphWithCallsites(cgFile);
    }

    cgFile.close();
    if(!cgFile)
    {
        std::cerr << "Error: failed writing callgraph to '" << cfg.saveCallgraphPath << "'\n";
        return false;
    }
    return true;
}

int Syspart::runArgs(std::ostream& out, const syspart_cli::AnalysisConfig& cfg)
{
    using syspart_cli::OutputFormat;

    std::vector<Function*> resolvedRoots;
    if(!buildCallGraph(cfg, resolvedRoots))
        return 1;

    if(!saveCallGraphIfRequested(cfg, resolvedRoots, /*directSyscallsComputed=*/false))
        return 1;

    struct ResolvedArgQuery {
        Function* func;
        int regId;
        std::string argLabel;
    };
    std::vector<ResolvedArgQuery> queries;
    queries.reserve(cfg.argQueries.size());

    for(const auto& q : cfg.argQueries)
    {
        Function* target = nullptr;
        if(q.isDlopenPreset)
        {
            target = resolveDlPresetFunction("dlopen");
            if(target == nullptr)
            {
                std::cerr << "Error: could not find 'dlopen' function in loaded modules\n";
                return 1;
            }
        }
        else if(q.isDlsymPreset)
        {
            target = resolveDlPresetFunction("dlsym");
            if(target == nullptr)
            {
                std::cerr << "Error: could not find 'dlsym' function in loaded modules\n";
                return 1;
            }
        }
        else
        {
            target = resolveFunctionSpec(q.funcSpec);
            if(target == nullptr)
            {
                std::cerr << "Error: function '" << q.funcSpec << "' not found\n";
                return 1;
            }
        }
        queries.push_back({target, q.regId, q.argLabel});
    }

    SyspartUtility util(program, &ip_callgraph, 0);
    util.initialize();

    if(cfg.format == OutputFormat::Text)
    {
        util.setArgOutput(&out, nullptr);
        for(const auto& q : queries)
        {
            std::unordered_set<UDResult> res;
            util.getArgumentsPassedToFunction(q.func, q.regId, res);
        }
        return 0;
    }

    // Structured JSON output
    out << "{\n";
    out << "  \"schema_version\": 1,\n";
    out << "  \"binary\": ";
    writeJsonString(out, cfg.binary);
    out << ",\n";
    out << "  \"indirect_mode\": ";
    writeJsonString(out, syspart_cli::indirectModeToString(cfg.indirectMode));
    out << ",\n";
    out << "  \"nss\": " << (cfg.resolveNss ? "true" : "false") << ",\n";
    out << "  \"queries\": [\n";

    for(size_t qi = 0; qi < queries.size(); ++qi)
    {
        const auto& q = queries[qi];
        std::vector<ArgCallsiteResult> callsites;
        util.setArgOutput(nullptr, &callsites);
        std::unordered_set<UDResult> res;
        util.getArgumentsPassedToFunction(q.func, q.regId, res);

        out << "    {\n";
        out << "      \"function\": ";
        writeJsonString(out, q.func->getName());
        out << ",\n";
        out << "      \"arg\": ";
        writeJsonString(out, q.argLabel);
        out << ",\n";
        out << "      \"reg_id\": " << std::dec << q.regId << ",\n";
        out << "      \"callsites\": [\n";
        for(size_t ci = 0; ci < callsites.size(); ++ci)
        {
            const auto& cs = callsites[ci];
            out << "        {\"target\": ";
            writeJsonString(out, cs.targetFunc);
            out << ", \"caller\": ";
            writeJsonString(out, cs.callerFunc);
            out << ", \"callsite\": ";
            writeHexAddrJson(out, cs.callsiteAddr);
            out << ", \"values\": [";
            for(size_t vi = 0; vi < cs.values.size(); ++vi)
            {
                const auto& v = cs.values[vi];
                if(vi > 0) out << ", ";
                out << "{\"type\": " << std::dec << v.type
                    << ", \"addr\": ";
                writeHexAddrJson(out, v.addr);
                out << ", \"desc\": ";
                writeJsonString(out, v.desc);
                out << ", \"func\": ";
                writeJsonString(out, v.funcName);
                out << ", \"module\": ";
                writeJsonString(out, v.moduleName);
                out << ", \"unknown\": " << (v.isUnknown ? "true" : "false");
                if(v.hasSymbol)
                {
                    out << ", \"symbol\": ";
                    writeJsonString(out, v.symbol);
                }
                out << "}";
            }
            out << "]}";
            if(ci + 1 < callsites.size()) out << ",";
            out << "\n";
        }
        out << "      ]\n";
        out << "    }";
        if(qi + 1 < queries.size()) out << ",";
        out << "\n";
    }

    out << "  ]\n";
    out << "}\n";
    return 0;
}

int Syspart::runPartition(std::ostream& out, const syspart_cli::AnalysisConfig& cfg)
{
    using syspart_cli::OutputFormat;

    std::vector<Function*> resolvedRoots;
    if(!buildCallGraph(cfg, resolvedRoots))
        return 1;

    NonReturnAnalysis nr;
    nr.run(program);

    Function* partFunc = resolveFunctionSpec(cfg.partitionFunc);
    if(partFunc == nullptr)
    {
        std::cerr << "Error: partition function '" << cfg.partitionFunc << "' not found\n";
        return 1;
    }

    IPCallGraphNode* partNode = ip_callgraph.getNode(partFunc);
    if(partNode == nullptr)
    {
        std::cerr << "Error: partition function '" << partFunc->getName()
                  << "' is not reachable in the constructed FCG\n";
        return 1;
    }

    address_t partAddr = static_cast<address_t>(cfg.partitionAddr);
    bool instrExists = false;
    for(auto block : CIter::children(partFunc))
    {
        for(auto instr : CIter::children(block))
        {
            if(instr->getAddress() == partAddr)
            {
                instrExists = true;
                break;
            }
        }
        if(instrExists) break;
    }
    if(!instrExists)
    {
        std::cerr << "Error: instruction address 0x" << std::hex << partAddr
                  << " not found in function '" << partFunc->getName() << "'\n" << std::dec;
        return 1;
    }

    auto threadStartFns = getThreadStartFunction();

    // Instruction-level CFG reachability submode (--reachable-to)
    if(!cfg.reachableToFunc.empty())
    {
        if(!saveCallGraphIfRequested(cfg, resolvedRoots, /*directSyscallsComputed=*/false))
            return 1;

        Function* targetFunc = resolveFunctionSpec(cfg.reachableToFunc);
        if(targetFunc == nullptr)
        {
            std::cerr << "Error: target function '" << cfg.reachableToFunc << "' not found\n";
            return 1;
        }

        bool isReachable = false;
        if(ip_callgraph.getNode(targetFunc) != nullptr)
        {
            stack_of_nodes_visited_nodes.clear();
            std::stack<std::pair<IPCallGraphNode*, address_t>> st;
            std::set<std::pair<IPCallGraphNode*, address_t>> visited;
            st.push({partNode, partAddr});

            while(!st.empty())
            {
                auto cur = st.top();
                st.pop();
                if(visited.count(cur) != 0)
                    continue;
                visited.insert(cur);

                Function* curFunc = cur.first->getFunction();
                if(curFunc == nullptr)
                    continue;

                if(findFunctionsReachable(cur.second, curFunc, targetFunc->getName()))
                {
                    isReachable = true;
                    break;
                }

                if(!curFunc->returns())
                    continue;
                if(threadStartFns.count(curFunc) != 0)
                    continue;

                auto parents = cur.first->getParentCallSites();
                for(const auto& pp : parents)
                {
                    st.push({pp.second, pp.first});
                }
            }
        }

        if(cfg.format == OutputFormat::Text)
        {
            out << targetFunc->getName() << (isReachable ? " is reachable from " : " is not reachable from ")
                << partFunc->getName() << "@0x" << std::hex << partAddr << std::dec << "\n";
        }
        else
        {
            out << "{\n";
            out << "  \"schema_version\": 1,\n";
            out << "  \"binary\": ";
            writeJsonString(out, cfg.binary);
            out << ",\n";
            out << "  \"indirect_mode\": ";
            writeJsonString(out, syspart_cli::indirectModeToString(cfg.indirectMode));
            out << ",\n";
            out << "  \"nss\": " << (cfg.resolveNss ? "true" : "false") << ",\n";
            out << "  \"from_func\": ";
            writeJsonString(out, partFunc->getName());
            out << ",\n";
            out << "  \"from_addr\": ";
            writeHexAddrJson(out, partAddr);
            out << ",\n";
            out << "  \"target_func\": ";
            writeJsonString(out, targetFunc->getName());
            out << ",\n";
            out << "  \"reachable\": " << (isReachable ? "true" : "false") << "\n";
            out << "}\n";
        }
        return 0;
    }

    // Temporal syscall partitioning submode
    findDirectSyscalls();
    auto derivedStart = high_resolution_clock::now();
    findDerived4();
    auto derivedStop = high_resolution_clock::now();
    std::cerr << "Derived syscalls generation: "
              << std::dec << duration_cast<seconds>(derivedStop - derivedStart).count() << " seconds\n";

    if(!saveCallGraphIfRequested(cfg, resolvedRoots, /*directSyscallsComputed=*/true))
        return 1;

    partitionSize = 0;
    partitionFns.clear();
    std::set<int> totSyscalls;

    std::stack<std::pair<IPCallGraphNode*, address_t>> st;
    std::set<std::pair<IPCallGraphNode*, address_t>> visited;
    st.push({partNode, partAddr});

    while(!st.empty())
    {
        auto cur = st.top();
        st.pop();
        if(visited.count(cur) != 0)
            continue;
        visited.insert(cur);

        Function* curFunc = cur.first->getFunction();
        if(curFunc == nullptr)
            continue;

        auto s = findSyscallsAccessible(cur.second, curFunc);
        totSyscalls.insert(s.begin(), s.end());

        if(!curFunc->returns())
            continue;
        if(threadStartFns.count(curFunc) != 0)
            continue;

        auto parents = cur.first->getParentCallSites();
        for(const auto& pp : parents)
        {
            st.push({pp.second, pp.first});
        }
    }

    std::set<int> finiSyscalls = getSyscallsofFini();
    totSyscalls.insert(finiSyscalls.begin(), finiSyscalls.end());

    std::stack<Function*> partFnsStack;
    for(auto* f : finiFuncs) partFnsStack.push(f);
    for(auto* f : partitionFns) partFnsStack.push(f);
    std::set<Function*> visitedPartitionFns;
    while(!partFnsStack.empty())
    {
        Function* f = partFnsStack.top();
        partFnsStack.pop();
        if(visitedPartitionFns.count(f) != 0)
            continue;
        visitedPartitionFns.insert(f);

        auto* ipNode = ip_callgraph.getNode(f);
        if(ipNode == nullptr)
            continue;

        const auto& directCh = ipNode->getDirectChildrenRef();
        const auto& indirectCh = ipNode->getIndirectChildrenRef();
        for(auto bl : CIter::children(f))
        {
            for(auto instr : CIter::children(bl))
            {
                partitionSize++;
                auto dIt = directCh.find(instr->getAddress());
                if(dIt != directCh.end())
                {
                    for(auto* ip : *(dIt->second))
                    {
                        if(visitedPartitionFns.count(ip->getFunction()) == 0)
                            partFnsStack.push(ip->getFunction());
                    }
                }
                auto indIt = indirectCh.find(instr->getAddress());
                if(indIt != indirectCh.end())
                {
                    for(auto* ip : *(indIt->second))
                    {
                        if(visitedPartitionFns.count(ip->getFunction()) == 0)
                            partFnsStack.push(ip->getFunction());
                    }
                }
            }
        }
    }

    std::set<int> startSyscalls = finiSyscalls;
    for(auto* rootFn : resolvedRoots)
    {
        auto* rootSys = getSysNode(rootFn);
        if(rootSys != nullptr)
        {
            auto rs = getSyscalls(rootSys);
            startSyscalls.insert(rs.begin(), rs.end());
        }
    }

    std::set<int> filteredSyscalls;
    std::set_difference(startSyscalls.begin(), startSyscalls.end(),
                        totSyscalls.begin(), totSyscalls.end(),
                        std::inserter(filteredSyscalls, filteredSyscalls.begin()));

    const size_t atCount = ip_callgraph.getGlobalATList().size();

    if(cfg.format == OutputFormat::Text)
    {
        out << "MAINLOOP " << std::dec << totSyscalls.size() << "\n";
        out << "JSON [";
        bool first = true;
        for(int sysno : totSyscalls)
        {
            if(!first) out << ",";
            first = false;
            out << std::dec << sysno;
        }
        out << "]\n";
        out << "MAIN " << std::dec << startSyscalls.size() << "\n";
        out << "AT " << std::dec << atCount << "\n";
        out << "PARTITION_SIZE " << std::dec << partitionSize << "\n";
        return 0;
    }

    out << "{\n";
    out << "  \"schema_version\": 1,\n";
    out << "  \"binary\": ";
    writeJsonString(out, cfg.binary);
    out << ",\n";
    out << "  \"indirect_mode\": ";
    writeJsonString(out, syspart_cli::indirectModeToString(cfg.indirectMode));
    out << ",\n";
    out << "  \"nss\": " << (cfg.resolveNss ? "true" : "false") << ",\n";
    out << "  \"partition\": {\"function\": ";
    writeJsonString(out, partFunc->getName());
    out << ", \"addr\": ";
    writeHexAddrJson(out, partAddr);
    out << "},\n";

    out << "  \"allowed_syscalls\": [";
    bool first = true;
    for(int sysno : totSyscalls)
    {
        if(!first) out << ", ";
        first = false;
        writeJsonString(out, formatSyscallName(system_calls, sysno));
    }
    out << "],\n";

    out << "  \"allowed_syscall_numbers\": [";
    first = true;
    for(int sysno : totSyscalls)
    {
        if(!first) out << ", ";
        first = false;
        out << std::dec << sysno;
    }
    out << "],\n";

    out << "  \"filtered_syscalls\": [";
    first = true;
    for(int sysno : filteredSyscalls)
    {
        if(!first) out << ", ";
        first = false;
        writeJsonString(out, formatSyscallName(system_calls, sysno));
    }
    out << "],\n";

    out << "  \"mainloop_syscall_count\": " << std::dec << totSyscalls.size() << ",\n";
    out << "  \"main_syscall_count\": " << std::dec << startSyscalls.size() << ",\n";
    out << "  \"filtered_syscall_count\": " << std::dec << filteredSyscalls.size() << ",\n";
    out << "  \"at_count\": " << std::dec << atCount << ",\n";
    out << "  \"partition_size\": " << std::dec << partitionSize << "\n";
    out << "}\n";
    return 0;
}

/******* INFO ABOUT AT FUNCTIONS AND WHERE IT IS ADDRESS TAKEN ***********/
void Syspart::run5(bool direct, bool icanalysisFlag)
{
    ip_callgraph.setProgram(program);
    ip_callgraph.setRoot(start_func);
    ip_callgraph.resolveNss(setup);
    ip_callgraph.setIcanalysis(icanalysisFlag);
    if(direct)
        ip_callgraph.generateDirectCallGraph();
    else
       ip_callgraph.generate();

    finiFuncs = ip_callgraph.getFiniFuncs();
    initFuncs = ip_callgraph.getInitFuncs();
    ip_callgraph.addNssEdges();

    int count=0;
    cout<<"SRC_FN_NAME \t SRC_FN_ADDR \t SRC_FN_MODULE \t SRC_INSTR_ADDR \t AT_FN_NAME \t AT_FN_ADDR \t AT_FN_MODULE\n";
    for(auto i : ip_callgraph.nodeMap)
    {
        auto node = i.second;
        auto atlist = node->getATList();
        for(auto at: atlist)
        {
            count++;
            auto instr = at.first;
            for(auto at_set : at.second)
            {
                auto f = at_set->getFunction();
                cout<<(node->getFunction())->getName()<<"\t"<<std::hex<<(node->getFunction())->getAddress()<<"\t"<<(node->getFunction())->getParent()->getParent()->getName()<<"\t"<<instr<<"\t"<<f->getName()<<"\t"<<f->getAddress()<<"\t"<<f->getParent()->getParent()->getName()<<endl;
            }
        }
    }
    cout<<"#GLOBAL AT LIST : "<<count<<endl;
    
}

//Method that prints if fork() and pcreate() methods are invoked in the application
void Syspart::run6(bool direct, bool icanalysisFlag)
{
    ip_callgraph.setProgram(program);
    ip_callgraph.setRoot(start_func);
    ip_callgraph.resolveNss(setup);
    ip_callgraph.setIcanalysis(icanalysisFlag);
    if(direct)
        ip_callgraph.generateDirectCallGraph();
    else
       ip_callgraph.generate();
    finiFuncs = ip_callgraph.getFiniFuncs();
    initFuncs = ip_callgraph.getInitFuncs();
    ip_callgraph.addNssEdges();
    for(auto i : ip_callgraph.nodeMap)
    {
        auto node = i.second;
        auto f = i.first;
        auto mod = (Module*)f->getParent()->getParent();
        //if(mod->getName() != "module-(executable)")
        //    continue;
        auto targets = node->getAllCallTargets();
        for(auto t : targets)
        {
            auto t_name = t->getFunction()->getName();
            //if(t_name.find("fork") != string::npos)
            if(t_name == "fork" || t_name == "fork_alias")
                cout<<"\n"<<t_name<<" is invoked in "<<f->getName()<<" " <<mod->getName()<<endl;
            else if(t_name.find("pthread_create") != string::npos)
                cout<<"\n"<<t_name<<" is invoked in "<<f->getName()<<" " <<mod->getName()<<endl;
            else if(t_name.find("pthread_exit") != string::npos)
                cout<<"\n"<<t_name<<" is invoked in "<<f->getName()<<" " <<mod->getName()<<endl;
            else if(t_name.find("pthread_cancel") != string::npos)
                cout<<"\n"<<t_name<<" is invoked in "<<f->getName()<<" " <<mod->getName()<<endl;


        }

    }
    auto thread_start_fns = getThreadStartFunction();
    cout<<"Thread start functions : "<<endl;
    for(auto th : thread_start_fns)
    {
        cout<<th->getName()<<" "<<th->getAddress()<<endl;
    }

}

/********* Function that find the difference between syscalls accessible from startfunc 
           and the syscalls accessible from function named 'fname' which is passed as 
           argument to the function ***********/
void Syspart::run7(bool direct, bool icanalysisFlag, string fname)
{
    ip_callgraph.setProgram(program);
    ip_callgraph.setRoot(start_func);
    ip_callgraph.resolveNss(setup);
    ip_callgraph.setIcanalysis(icanalysisFlag);
    if(direct)
        ip_callgraph.generateDirectCallGraph();
    else
       ip_callgraph.generate();
    finiFuncs = ip_callgraph.getFiniFuncs();
    initFuncs = ip_callgraph.getInitFuncs();
    ip_callgraph.addNssEdges();
    findDirectSyscalls();
    findDerivedSyscalls(start_func);
    getSyscallInfo(start_func);

    auto main_loop_func = findFunctionByName(fname);
    if(main_loop_func == NULL)
        return;
    getSyscallInfo(main_loop_func);
    auto ip1 = ip_callgraph.getNode(start_func);
    if(ip1 == NULL)
        return;
    auto s1 = syscall_mapping.find(ip1 );
    if(s1 == syscall_mapping.end())
        return;
    auto all = getSyscalls(s1->second);

    auto ip2 = ip_callgraph.getNode(main_loop_func);
    if(ip2 == NULL)
        return;
    auto s2 = syscall_mapping.find(ip2);
    if(s2 == syscall_mapping.end())
        return;
    auto mainloop = getSyscalls(s2->second);
    set<int> filtered;
    set_difference(all.begin(), all.end(), mainloop.begin(), mainloop.end(), std::inserter(filtered, filtered.begin()));
    cout<<"\nFiltered system calls : ";
    for(auto i : filtered)
        cout<<system_calls[i]<<" ";
    cout<<"\nTotal system calls of function : "<<mainloop.size()<<endl;
}

void Syspart::getPartitionSize(bool direct, bool icanalysisFlag, string fname)
{
    ip_callgraph.setProgram(program);
    ip_callgraph.setRoot(start_func);
    ip_callgraph.resolveNss(setup);
    ip_callgraph.setIcanalysis(icanalysisFlag);
    if(direct)
        ip_callgraph.generateDirectCallGraph();
    else
       ip_callgraph.generate();
    finiFuncs = ip_callgraph.getFiniFuncs();
    initFuncs = ip_callgraph.getInitFuncs();
    ip_callgraph.addNssEdges();
    auto f = findFunctionByName(fname);
    stack<Function*> fStack;
    set<Function*> visitedPartitionFns;
    fStack.push(f);
    int partitionSize=0;
    while(!fStack.empty())
    {
        auto fun = fStack.top();
        fStack.pop();
        if(visitedPartitionFns.find(fun) != visitedPartitionFns.end())
            continue;
        visitedPartitionFns.insert(fun);

        auto ip_node = ip_callgraph.getNode(fun);
        if(ip_node == NULL)
            continue;
        auto direct_ch = ip_node->getDirectChildren();
        auto indirect_ch = ip_node->getIndirectChildren();
        for(auto bl : CIter::children(fun))
        {
            for(auto instr : CIter::children(bl))
            {
                partitionSize++;

                auto d_iter = direct_ch.find(instr->getAddress());
                if(d_iter != direct_ch.end())
                {
                    for(auto ip : *(d_iter->second))
                    {
                        if(visitedPartitionFns.find(ip->getFunction()) == visitedPartitionFns.end())
                            fStack.push(ip->getFunction());
                    }
                }
                auto ind_iter = indirect_ch.find(instr->getAddress());
                if(ind_iter != indirect_ch.end())
                {
                    for(auto ip : *(ind_iter->second))
                    {
                        if(visitedPartitionFns.find(ip->getFunction()) == visitedPartitionFns.end())
                            fStack.push(ip->getFunction());
                    }
                }
            }
        }
    }
    cout<<"Partition size of function "<<fname<<" "<<partitionSize<<endl;
}

void Syspart::ifPathExists(string start,string end, bool icanalysisFlag)
{
    ip_callgraph.setProgram(program);
    ip_callgraph.setRoot(start_func);
    ip_callgraph.resolveNss(setup);

    ip_callgraph.setIcanalysis(icanalysisFlag);
    ip_callgraph.generate();
    finiFuncs = ip_callgraph.getFiniFuncs();
    initFuncs = ip_callgraph.getInitFuncs();
    ip_callgraph.addNssEdges();

    auto start_func = findFunctionByName(start);
    auto end_func = findFunctionByName(end);
    auto start_node = ip_callgraph.getNode(start_func);
    auto end_node = ip_callgraph.getNode(end_func);
    if(start_node == NULL)
    {
        cout<<"Node for "<<start<<" doesn't exist"<<endl;
        return;
    }
    if(end_node == NULL)
    {
        cout<<"Node for "<<end<<" doesn't exist"<<endl;
        return;
    }
    stack<IPCallGraphNode*> st;
    st.push(start_node);
    set<IPCallGraphNode*> visited;
    bool flag = false;
    while(!st.empty() && !flag)
    {
        auto cur = st.top();
        st.pop();
        if(visited.count(cur) != 0)
            continue;
        auto children = cur->getAllCallTargets();
        for(auto ch : children)
        {
            if(ch->getFunction()->getName() == end)
            {
                cout<<end<<" is reachable from "<<start<<endl;
                flag = true;
                break;
            }
            st.push(ch);
        }
        visited.insert(cur);
    }
    if(!flag)
        cout<<"NOT REACHABLE"<<endl;
}

void Syspart::getCallPath(IPCallGraphNode* n, int depth, set<IPCallGraphNode*> *visited, set<Function*> atlist)
{
    if(visited->count(n) != 0)
        return;
    visited->insert(n);
    if(n->hasIndirectCall())
    {
        cout<<"Indirect call at "<<n->getFunction()->getName()<<endl;
        //return;
    }

    if(atlist.count(n->getFunction()) != 0)
    {
        cout<<"AT "<<n->getFunction()->getName()<<endl;
        //return;
    }
    auto parents = n->getParentWithType();
    for(auto p : parents)
    {
        if(p.second)
        {
            address_t p_addr;
            IPCallGraphNode* parent_node;
            tie(p_addr, parent_node) = p.first;
            for(int i=0; i<depth; i++)
            {
                cout<<"   ";
            }
            cout<<n->getFunction()->getName()<<" "<<n->getFunction()->getParent()->getParent()->getName()<<" <- "<<parent_node->getFunction()->getName()<<" "<<parent_node->getFunction()->getParent()->getParent()->getName()<<endl;
            getCallPath(parent_node, depth+1, visited, atlist);
        }
    }
   // auto parents = n->getDirectCallTargets();//n->getParent();
    if(parents.size() == 0)
    {
        cout<<"No direct call to function "<<n->getFunction()->getName()<<endl;
    }

}

/****** Function which traces back the callpath of functions which are passed as argument to the function, 
        back to main() *****/
void Syspart::run8(bool direct, bool icanalysisFlag, vector<string> funcs)
{
    ip_callgraph.setProgram(program);
    ip_callgraph.setRoot(start_func);
    ip_callgraph.resolveNss(setup);
    ip_callgraph.setIcanalysis(icanalysisFlag);
    if(direct)
        ip_callgraph.generateDirectCallGraph();
    else
       ip_callgraph.generate();

    finiFuncs = ip_callgraph.getFiniFuncs();
    initFuncs = ip_callgraph.getInitFuncs();
    ip_callgraph.addNssEdges();
    auto atlist = ip_callgraph.getGlobalATList();
    //string funcs[] = { "longjmp","__longjmp", "_setjmp", "__pthread_unwind" };
    for(auto f : funcs)
    {
        cout<<"Function "<<f<<endl;
         auto func = findFunctionByName(f);
         if(func == NULL)
         {
            cout<<"No function with name "<<f<<endl;
             continue;
         }
         auto ip_node = ip_callgraph.getNode(func);
         if(ip_node == NULL)
         {
            cout<<"No ipcallgraph node for function "<<f<<endl;
             continue;      
         }
         set<IPCallGraphNode*> visited;
         getCallPath(ip_node, 0, &visited, atlist);
             
    }


}

/**** FUNCTION WHICH PRINTS FOR EACH AT FUNCTION, THE SYSTEM CALLS THAT ARE ACCESSIBLE 
      ONLY USING DIRECT EDGES FROM THE AT FUNCTION ****/
void Syspart::run9(bool direct, bool icanalysisFlag)
{
    ip_callgraph.setProgram(program);
    ip_callgraph.setRoot(start_func);
    ip_callgraph.resolveNss(setup);
    ip_callgraph.setIcanalysis(icanalysisFlag);
    if(direct)
        ip_callgraph.generateDirectCallGraph();
    else
       ip_callgraph.generate();
    ip_callgraph.addNssEdges();
    finiFuncs = ip_callgraph.getFiniFuncs();
    initFuncs = ip_callgraph.getInitFuncs();
    auto atlist = ip_callgraph.getGlobalATList();

    findDirectSyscalls();
    findDerivedSyscalls(start_func);

    for(auto at : atlist)
    {
        //cout<<"FUNC : "<<at->getName()<<endl;
        auto node = ip_callgraph.getNode(at);
        
        stack<IPCallGraphNode*> st;
        st.push(node);
        vector<IPCallGraphNode*> visited;
        while(!st.empty())
        {
            auto ipnode = st.top();
            st.pop();
            if(find(visited.begin(), visited.end(), ipnode) != visited.end())
                continue;
            auto f1 = ipnode->getFunction();
            //cout<<"STACK FUNC : "<<f1->getName()<<endl;
            for(auto w : who_invokes_syscalls)
            {
                for(auto snode : w.second)
                {
                    auto f2 = snode->func;
                    //cout<<"W " <<f2->getName()<<" "<<system_calls[w.first]<<endl;  
                    if(f1->getName() == f2->getName() && f1->getAddress() == f2->getAddress() && f1->getParent()->getParent() == f2->getParent()->getParent())
                    {
                        cout<<system_calls[w.first]<<"\t"<<f1->getName()<<"\t"<<at->getName()<<"\t"<<endl;
                    }
                }
            }
            auto direct_children = ipnode->getDirectCallTargets();
            for(auto d : direct_children)
            {
                st.push(d);
            }
            visited.push_back(ipnode);
        }
    }
}

/**** PRINT ONLY INDIRECT EDGES OF CALLGRAPH ********/
void Syspart::run12(bool direct, bool icanalysisFlag)
{
    ip_callgraph.setProgram(program);
    ip_callgraph.setRoot(start_func);
    ip_callgraph.resolveNss(setup);
    ip_callgraph.setIcanalysis(icanalysisFlag);
    if(direct)
        ip_callgraph.generateDirectCallGraph();
    else
       ip_callgraph.generate();
    finiFuncs = ip_callgraph.getFiniFuncs();
    initFuncs = ip_callgraph.getInitFuncs();
    ip_callgraph.addNssEdges();
    ip_callgraph.printIndirectEdges();
      
}

void Syspart::printAICT(bool icanalysisFlag)
{
    ip_callgraph.setProgram(program);
    ip_callgraph.setRoot(start_func);
    ip_callgraph.resolveNss(setup);
    ip_callgraph.setIcanalysis(icanalysisFlag);
    ip_callgraph.generate();
    finiFuncs = ip_callgraph.getFiniFuncs();
    initFuncs = ip_callgraph.getInitFuncs();
    ip_callgraph.addNssEdges();
    int sum = 0;
    int n = 0;
    int napp=0;
    int sumapp=0;
    for(auto node_map : ip_callgraph.nodeMap)
    {
        auto node = node_map.second;
        auto indirect_ch  = node->getIndirectChildren();
        auto mod_node = node->getFunction()->getParent()->getParent();

        for(const auto& ind : indirect_ch)
        {
            sum += (ind.second)->size();
            n++;
            if(mod_node->getName() == "module-(executable)")
            {
                sumapp += (ind.second)->size();
                napp++;
            }
        }

    }

    cout<<"#INDIRECT CALLS : "<< std::dec<< n <<endl;
    cout<<"#AVERAGE INDIRECT CALL TARGET : "<< (sum/n) << endl;
    cout<<"GLOBAL AT LIST : "<<(ip_callgraph.getGlobalATList()).size()<<endl;
    cout<<"#APP INDIRECT CALLS : "<< napp <<endl;
    cout<<"#APP AVERAGE INDIRECT CALL TARGET : "<< (sumapp/napp) << endl;
}

void Syspart::getSyscallsFromDlsym(bool direct, bool icanalysisFlag, string file_name)
{
    struct data
    {
        Function* called_fn;
        Instruction* called_addr;
        Instruction* used_addr;
        string sym;
        string lib;
        Module* mod;
    };
    vector<data> values;
    DataFlow df;
    for(auto module : CIter::children(program))
    {
        for(auto func : CIter::functions(module))
        {
            df.addUseDefFor(func);
        }
    }
    ifstream myfile(file_name);
    string line;
    map<string,Module*> seen_libs;
    if(myfile.is_open())
    {
        while(getline(myfile, line))
        {
            istringstream ss(line);
            int i=0;
            string fn,addr,sym,lib;
            while(ss)
            {
                string word;
                ss >> word;
                if(i==0)
                    fn=word;
                else if(i==1)
                    addr=word;
                else if(i==2)
                    sym=word;
                else if(i==3)
                    lib=word;
                i++;
            }
            if(sym=="UNKNOWN")
                continue;      
    
            address_t call_addr = (address_t)stol(addr, NULL, 16);
            int flag = 0;
            Function* call_func=NULL;
            Instruction* call_instr=NULL;
            for(auto module : CIter::children(program))
            {
                for(auto func : CIter::functions(module))
                {
                    if(func->getName() != fn)
                        continue;
                    for(auto bl : CIter::children(func))
                    {
                        for(auto instr : CIter::children(bl))
                        {
                            if(instr->getAddress() == call_addr)
                            {
                                call_func=func;
                                call_instr=instr;
                                flag = 1;
                                break;
                            }

                        }
                    }
                }
            }
            if(flag == 0)
            {
                cout<<"Function "<<fn<<" with addr "<<std::hex<<call_addr<<" not found"<<endl;
                continue;
            }
            
                    Module* mm;
                    auto it = seen_libs.find(lib);
                    if(it == seen_libs.end())
                    {
                        std::vector<std::string> libToLoad;
                        libToLoad.push_back(lib);
                        auto modules = setup->addExtraLibraries(libToLoad);
                        for(auto m : modules)
                        {
                            mm = m;
                        }
                        seen_libs[lib] = mm;
                    }
                    else
                    {
                        mm=it->second;
                    }
                    int foundSym=0;
                    Function* sym_func;
                    Module* sym_mod;
                    Instruction* used_addr = NULL;
                    struct data d1 = {call_func, call_instr, used_addr, sym, lib, mm};
                    
                    
                    values.push_back(d1);
        }
    }
    else
    {
        cout<<"Error file"<<endl;
    }
    myfile.close();
    
    ip_callgraph.setProgram(program);
    ip_callgraph.setRoot(start_func);
    ip_callgraph.setIcanalysis(false);
    ip_callgraph.resolveNss(setup);

    ip_callgraph.addNssEdges();
    for(auto v : values)
    {
        cout<<"Value "<<v.sym<<" "<<v.lib<<endl;
        //Find Function obj of v.sym in v.mod
        vector<Function*> sym_funcs;
        int sym_found=0;
        for(auto f : CIter::functions(v.mod))
        {
            if(f->getName() == v.sym)
            {
                sym_found=1;
                sym_funcs.push_back(f);
                break;
            }
        }
        if(sym_found == 0)
        {
            for(auto region : CIter::regions(v.mod))
            {
                for(auto ds : CIter::children(region))
                {
                    for(auto gl : ds->getGlobalVariables())
                    {
                        if(gl->getName() == v.sym)
                        {
                            auto st = gl->getAddress();
                            auto en = gl->getAddress() + gl->getSize();
                            cout<<"Global variable at address "<<std::hex<<st<<" and  "<<en<<endl;
                            for(auto dv : CIter::children(ds))
                            {
                                cout<<"\n \t \t \t \t"<<std::hex<<dv->getAddress()<<" " <<dv->getName()<<" Size "<<dv->getSize()<<endl;
                                if(dv->getAddress() >= st && dv->getAddress() < en)
                                {
                                    auto dvLink = dv->getDest();
                                    if(dvLink)
                                    {
                                        auto dvTarget = dvLink->getTarget();
                                        if(dvTarget)
                                        {
                                            auto dvTargetAddr = dvLink->getTargetAddress();
                                            if(Function* global_fun = dynamic_cast<Function*>(dvTarget))
                                            {
                                                cout<<"Link to function "<<global_fun->getName()<<endl;
                                                sym_funcs.push_back(global_fun);
                                                sym_found=1; 
                                            }
                                            else if(auto plt = dynamic_cast<PLTTrampoline *>(dvTarget))
                                            {
                                                if(auto plt_target = dynamic_cast<Function *>(plt->getTarget()))
                                                {
                                                    cout<<"Link to PLT "<<plt_target->getName()<<endl;
                                                    sym_funcs.push_back(global_fun);
                                                    sym_found=1;
                                                }
                                            }
                                      
                                            else if(DataSection* global_data = dynamic_cast<DataSection*>(dvTarget))
                                            {
                                                cout<<"Refers to "<<dvLink->getTargetAddress()<<" DS "<<global_data->getName()<<endl;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        if(sym_found == 0)
        {
            cout<<"No sym "<<v.sym<<" found in "<<v.lib<<endl;
            continue;
        }
        for(auto sym_func : sym_funcs)
        {
            ip_callgraph.addFunctionRoot(sym_func);
        }
        
    }
    cout<<"Going to generate"<<endl;
    ip_callgraph.generate();
    finiFuncs = ip_callgraph.getFiniFuncs();
    initFuncs = ip_callgraph.getInitFuncs();
    cout<<"Generation done"<<endl;
    /*for(auto f : ip_callgraph.nodeMap)
    {
        cout<<(f.first)->getName()<<" "<<(f.first)->getParent()->getParent()->getName()<<endl;
    }*/
    vector<IPCallGraphNode*> moreAT;
    for(auto v : values)
    {
        auto node = ip_callgraph.getNode(v.called_fn);
        if(node == NULL)
        {
            cout<<"No node with "<<v.called_fn->getName()<<endl;
            continue;
        }
        //Find Function obj of v.sym in v.mod
        vector<Function*> sym_funcs;
        int sym_found=0;
        for(auto f : CIter::functions(v.mod))
        {
            if(f->getName() == v.sym)
            {
                sym_found=1;
                sym_funcs.push_back(f);
                break;
            }
        }
        if(sym_found == 0)
        {
            for(auto region : CIter::regions(v.mod))
            {
                for(auto ds : CIter::children(region))
                {
                    for(auto gl : ds->getGlobalVariables())
                    {
                        if(gl->getName() == v.sym)
                        {
                            auto st = gl->getAddress();
                            auto en = gl->getAddress() + gl->getSize();
                            cout<<"Global variable at address "<<std::hex<<st<<" and  "<<en<<endl;
                            for(auto dv : CIter::children(ds))
                            {
                                if(dv->getAddress() >= st && dv->getAddress() < en)
                                {
                                    auto dvLink = dv->getDest();
                                    if(dvLink)
                                    {
                                        auto dvTarget = dvLink->getTarget();
                                        if(dvTarget)
                                        {
                                            auto dvTargetAddr = dvLink->getTargetAddress();
                                            if(Function* global_fun = dynamic_cast<Function*>(dvTarget))
                                            {
                                                cout<<"Link to function "<<global_fun->getName()<<endl; 
                                                sym_funcs.push_back(global_fun);
                                                sym_found=1;
                                            }
                                            else if(auto plt = dynamic_cast<PLTTrampoline *>(dvTarget))
                                            {
                                                if(auto plt_target = dynamic_cast<Function *>(plt->getTarget()))
                                                {
                                                    cout<<"Link to PLT "<<plt_target->getName()<<endl;
                                                    sym_funcs.push_back(plt_target);
                                                    sym_found=1;
                                                }
                                            }
                                            else if(DataSection* global_data = dynamic_cast<DataSection*>(dvTarget))
                                            {
                                                cout<<"Refers to "<<dvTargetAddr<<" DS "<<global_data->getName()<<endl;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        if(sym_found == 0)
        {
            cout<<"No sym "<<v.sym<<" found in "<<v.lib<<endl;
            continue;
        }        
        for(auto sym_func : sym_funcs)
        {
            auto called_node = ip_callgraph.getNode(sym_func);
            if(called_node == NULL)
            {
                cout<<"No node with "<<sym_func->getName()<<endl;
                continue;
            }
            cout<<"Adding AT function "<<v.sym<<" "<<v.lib<<endl;
            ip_callgraph.addATFunction((v.called_addr)->getAddress(), v.called_fn, sym_func);
            auto res = ip_callgraph.forwardDataFlow(v.called_fn, v.called_addr, sym_func);               
            if(!res)        //Cannot be filtered
            {
                ip_callgraph.addtoGlobalATList(sym_func);
                auto sym_node = ip_callgraph.getNode(sym_func);
                if(sym_node != NULL)
                    moreAT.push_back(sym_node);
            }
            cout<<"Done adding AT function"<<endl;
        }

        //node->insertCallTarget((v.used_addr)->getAddress(), false, called_node);
    }

    if(moreAT.size() > 0)
    {
        cout<<"Updating"<<endl;
	
	for (auto& f : ip_callgraph.nodeMap)  // auto& to avoid copying
	{
	    auto ipnode = f.second;
	    auto indirect_children = ipnode->getIndirectChildren();  // reference to map

	    for (auto& ind : indirect_children)  // auto& to modify via updateIndirectChildren
    	    {
        	auto addr = ind.first;
	        auto& node_vec_ptr = ind.second;     // shared_ptr<const vector<IPCallGraphNode*>>
        	auto& node_vec = *node_vec_ptr;      // dereference to get vector

	        // Create a new vector with existing nodes + moreAT
        	std::set<IPCallGraphNode*> merged(node_vec.begin(), node_vec.end());
	        merged.insert(moreAT.begin(), moreAT.end());

        	// Update the indirect children using ChildListManager
	        ipnode->updateIndirectChildren(addr, merged);
    	    }
	}
   }

    //ip_callgraph.printCallGraph();
    cout<<"Finding direct system calls"<<endl;
    findDirectSyscalls();
    cout<<"Finding derived system calls"<<endl;
    findDerivedSyscalls(start_func);
    cout<<"Done"<<endl;
    for(auto f : ip_callgraph.nodeMap)
        {
            getSyscallInfo(f.first);
        }    
}

int Syspart::getNoReturnFnCount()
{
    int count=0;
    for(auto module : CIter::children(program))
    {
        for(auto func : CIter::functions(module))
        {
            if(!func->returns())
            {
                count++;
            }
        }
    }
    return count;
}

