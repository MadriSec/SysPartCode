#include <iostream>
#include <typeinfo>
#include <stack>
#include <fstream>
#include <sstream>
using namespace std;
#include <chrono>
using namespace std::chrono;
#include "chunk/link.h"
#include "instr/linked-x86_64.h"
#include "ipcallgraph.h"
#include "elf/elfspace.h"
#include "chunk/dump.h"
#include "chunk/program.h"
#include "disasm/makesemantic.h"
#include "conductor/conductor.h"
#include "pass/chunkpass.h"
#include "analysis/walker.h"
#include "elf/elfdynamic.h"
#include "pass/collapseplt.h"
#include "pass/resolveplt.h"
#include "syspartUtility.h"
#include <climits> //For INT_MIN
#include <limits>

#undef DEBUG_GROUP
#define DEBUG_GROUP ipcallgraph
#define D_ipcallgraph 20
#include "log/log.h"
#include "log/registry.h"


void IPCallGraphNode::insertCallTarget(address_t iaddr, bool isDirect, IPCallGraphNode * t) {
    auto & childrenMap = isDirect ? direct_children : indirect_children;

    auto it = childrenMap.find(iaddr);

    if (it != childrenMap.end()) {
        childrenMap[iaddr] = listManager.addChild(it -> second, t);
    } else {
        childrenMap[iaddr] = listManager.getOrCreate({
            t
        });
    }
}

void IPCallGraphNode::insertSharedIndirectTargetList(address_t iaddr, const ChildListPtr& sharedList) {
    auto it = indirect_children.find(iaddr);
    if (it == indirect_children.end()) {
        indirect_children[iaddr] = sharedList;
    } else if (it->second != sharedList) {
        std::vector<IPCallGraphNode*> merged(*it->second);
        std::unordered_set<IPCallGraphNode*> seen(merged.begin(), merged.end());
        for (auto* n : *sharedList) {
            if (seen.insert(n).second) {
                merged.push_back(n);
            }
        }
        indirect_children[iaddr] = listManager.getOrCreate(merged);
    }
}

void IPCallGraphNode::replaceSharedIndirectTargetList(address_t iaddr, const ChildListPtr& oldShared, const ChildListPtr& newShared) {
    auto it = indirect_children.find(iaddr);
    if (it == indirect_children.end() || it->second == oldShared) {
        indirect_children[iaddr] = newShared;
    } else if (it->second != newShared) {
        std::vector<IPCallGraphNode*> merged(*it->second);
        std::unordered_set<IPCallGraphNode*> seen(merged.begin(), merged.end());
        for (auto* n : *newShared) {
            if (seen.insert(n).second) {
                merged.push_back(n);
            }
        }
        indirect_children[iaddr] = listManager.getOrCreate(merged);
    }
}

Function * IPCallGraphNode::getFunction() {
    return func;
}

void IPCallGraphNode::insertParent(address_t addr, IPCallGraphNode * p, bool type) {
    parent[addr] = p;
    tuple < address_t, IPCallGraphNode * > t1(addr, p);
    parentType[t1] = type;
}

set < IPCallGraphNode * > IPCallGraphNode::getAllCallTargets() {
    set < IPCallGraphNode * > s;
    std::unordered_set<const std::vector<IPCallGraphNode*>*> seenLists;
    for (const auto & c: direct_children) {
        if (!seenLists.insert(c.second.get()).second) continue;
        const auto & vec = * (c.second); // dereference shared_ptr
        s.insert(vec.begin(), vec.end()); // insert all elements into set
    }

    // Indirect children
    for (const auto & c: indirect_children) {
        if (!seenLists.insert(c.second.get()).second) continue;
        const auto & vec = * (c.second);
        s.insert(vec.begin(), vec.end());
    }
    return s;
}

void IPCallGraph::addFunctionRoot(Function * func) {
    if (functionRootSet.find(func) != functionRootSet.end()) {
        return;
    }
    functionRootSet.insert(func);
    functionRoots.push_back(func);
    auto start_iter = nodeMap.find(func);
    if (start_iter == nodeMap.end()) {
        IPCallGraphNode * start_node = new IPCallGraphNode(func, listManager);
        nodeMap[func] = start_node;
    }
}

void IPCallGraph::expandGlobalATList(const std::vector<Function*>& extraATFuncs) {
    bool addedAny = false;
    for (auto* f : extraATFuncs) {
        if (!f) continue;
        globalATList.insert(f);
        auto it = nodeMap.find(f);
        IPCallGraphNode* node_f = nullptr;
        if (it == nodeMap.end()) {
            node_f = new IPCallGraphNode(f, listManager);
            nodeMap[f] = node_f;
        } else {
            node_f = it->second;
        }
        if (allAT.insert(node_f).second) {
            node_f->setAllATParentHub(&unresolvedIndirectCallSites, &unresolvedIndirectCallers);
            addedAny = true;
        }
    }
    if (!addedAny) return;

    auto oldAllATListPtr = allATListPtr;
    std::vector<IPCallGraphNode*> allATVec(allAT.begin(), allAT.end());
    allATListPtr = listManager.getOrCreate(allATVec);
    for (const auto& site : unresolvedIndirectCallSites) {
        site.second->replaceSharedIndirectTargetList(site.first, oldAllATListPtr, allATListPtr);
    }
}

void IPCallGraph::setRoot(Function * func) {
    functionRoots.push_back(func);
    functionRootSet.insert(func);
    auto start_iter = nodeMap.find(func);
    if (start_iter == nodeMap.end()) {
        IPCallGraphNode * start_node = new IPCallGraphNode(func, listManager);
        nodeMap[func] = start_node;
    }

}

const vector < Function * >& IPCallGraph::getInitFuncs() const {
    return initFuncs;
}

const vector < Function * >& IPCallGraph::getFiniFuncs() const {
    return finiFuncs;
}

void IPCallGraph::addEdge(address_t addr, Function * start, Function * end, bool isDirect) {
    auto start_iter = nodeMap.find(start);
    auto end_iter = nodeMap.find(end);
    IPCallGraphNode * start_node;
    IPCallGraphNode * end_node;

    if (start_iter == nodeMap.end()) {
        start_node = new IPCallGraphNode(start, listManager);
        nodeMap[start] = start_node;

    } else
        start_node = (start_iter) -> second;

    if (end_iter == nodeMap.end()) {
        end_node = new IPCallGraphNode(end, listManager);

        nodeMap[end] = end_node;
    } else
        end_node = (end_iter) -> second;

    start_node -> insertCallTarget(addr, isDirect, end_node);
    end_node -> insertParent(addr, start_node, isDirect);
}

void IPCallGraph::addATFunction(address_t addr, Function * start, Function * ATfunc) {
    (void)addr;
    if (nodeMap.find(start) == nodeMap.end()) {
        IPCallGraphNode * start_node = new IPCallGraphNode(start, listManager);
        LOG(15, start << " " << start_node << " " << std::hex << start -> getAddress() << " " << start -> getName());
        nodeMap[start] = start_node;
    }

    if (nodeMap.find(ATfunc) == nodeMap.end()) {
        IPCallGraphNode * ATfunc_node = new IPCallGraphNode(ATfunc, listManager);
        LOG(15, ATfunc << " " << ATfunc_node << " " << std::hex << ATfunc -> getAddress() << " " << ATfunc -> getName());
        nodeMap[ATfunc] = ATfunc_node;
    }
}

void IPCallGraph::addIndirectSource(address_t addr, Function * func) {
    auto f_iter = nodeMap.find(func);
    IPCallGraphNode * n;
    if (f_iter == nodeMap.end()) {
        n = new IPCallGraphNode(func, listManager);
        LOG(15, func << " " << n << " " << std::hex << func -> getAddress() << " " << func -> getName());

        nodeMap[func] = n;
    } else
        n = (f_iter) -> second;
    n -> addIndirectSource(addr);
}

void IPCallGraph::findData() {
    initFuncs.clear();
    finiFuncs.clear();

    for (auto module: CIter::children(this -> program)) {
        LOG(20, "\n Module : " << module -> getName() << " " << std::hex << module -> getBaseAddress() << endl);
        for (auto region: CIter::regions(module)) {
            LOG(20, "\n \t Region : " << region -> getName() << endl);

            for (auto dataSection: CIter::children(region)) {
                if (dataSection -> isData()) {
                    isModuleVisited[module][dataSection] = false;
                }
                LOG(20, "\n \t \t Data Section : " << dataSection -> getName() << " " << dataSection -> getType() << endl);

                for (auto var: CIter::children(dataSection)) {
                    auto link = var -> getDest();
                    if (link) {
                        if (auto target = dynamic_cast < Function * > ( & * link -> getTarget())) {
                            LOG(20, "\t \t \t \t Link to func " << target -> getName() << " " << target -> getAddress() << " " << link -> getTargetAddress());

                            if (dataSection -> getName() == ".fini" || dataSection -> getName() == ".fini_array" || dataSection -> getName() == ".dtors") {
                                LOG(20, "FINI Function " << target -> getName() << " found in " << dataSection -> getName());
                                addFunctionRoot(target);
                                finiFuncs.push_back(target);
                            }
                            if (dataSection -> getName() == ".preinit_array" || dataSection -> getName() == ".init_array" || dataSection -> getName() == ".ctors") {
                                LOG(20, "INIT Function " << target -> getName() << " found in " << dataSection -> getName());
                                addFunctionRoot(target);
                                initFuncs.push_back(target);
                            }
                        }
                    }
                }
            }
        }
        auto init = CIter::named(module -> getFunctionList()) -> find("_init");
        if (init) {
            addFunctionRoot(init);
            initFuncs.push_back(init);
        }
        auto fini = CIter::named(module -> getFunctionList()) -> find("_fini");
        if (fini) {
            addFunctionRoot(fini);
            finiFuncs.push_back(fini);
        }
    }
}

void IPCallGraph::generateIndirectEdges(IPCallGraphNode * n) {
    const auto& ics = n -> getIndirectCallSitesRef();
    if (ics.empty()) return;

    auto cur_func = n -> getFunction();
    for (auto bl: CIter::children(cur_func)) {
        for (auto instr: CIter::children(bl)) {
            auto addr = instr -> getAddress();
            if (ics.count(addr) == 0) //Not an indirect call
                continue;
            if (icanalysisFlag && n -> isIcallResolved(addr)) {
                continue;
            }
            n -> setIcallResolved(addr, false);
            n -> insertSharedIndirectTargetList(addr, allATListPtr);
            unresolvedIndirectCallSites.emplace_back(addr, n);
            unresolvedIndirectCallers.insert(n);
        }
    }
}

void IPCallGraph::printCallGraphWithCallsites(std::ostream& out) {
    auto start = high_resolution_clock::now();
    for (auto n: nodeMap) {
        auto node = n.second;
        auto mod = (n.first) -> getParent() -> getParent() -> getName();
        for (const auto & c: node -> getDirectChildrenRef()) {
            for (auto nn: * (c.second)) {
                out << "DIRECT " << mod << " " << std::hex << c.first << " " << (n.first) -> getName() << " " << nn -> getFunction() -> getAddress() << " " << nn -> getFunction() -> getName() << " " << nn -> getFunction() -> getParent() -> getParent() -> getName() << " " << (n.first) -> getAddress() << '\n';
            }
        }
        for (const auto & c: node -> getIndirectChildrenRef()) {

            if (node -> isIcallResolved(c.first)) {
                for (auto nn: * (c.second)) {
                    out << "INDIRECT_RESOLVED " << mod << " " << std::hex << c.first << " " << (n.first) -> getName() << " " << nn -> getFunction() -> getAddress() << " " << nn -> getFunction() -> getName() << " " << nn -> getFunction() -> getParent() -> getParent() -> getName() << " " << (n.first) -> getAddress() << '\n';
                }
            } else {
                for (auto nn: * (c.second)) {
                    out << "INDIRECT " << mod << " " << std::hex << c.first << " " << (n.first) -> getName() << " " << nn -> getFunction() -> getAddress() << " " << nn -> getFunction() -> getName() << " " << nn -> getFunction() -> getParent() -> getParent() -> getName() << " " << (n.first) -> getAddress() << '\n';
                }
            }
        }
    }
    auto stop = high_resolution_clock::now();
    auto duration = duration_cast < seconds > (stop - start);
    std::cerr << "Print call graph edges: " << std::dec << duration.count() << " seconds" << endl;
}

void IPCallGraph::findDirectEdges(Function *f)
{
	if (visited_direct.count(f) != 0)
		return;
	
	if (!f){
		return;
	}

	for (auto bl : CIter::children(f))
	{
		for (auto instr : CIter::children(bl))
		{
			auto semantic = instr->getSemantic();
			if (auto cfi = dynamic_cast<ControlFlowInstruction *>(semantic)) // Handling control flow instruction(direct edges)
			{
				auto link = cfi->getLink();
				auto target = link->getTarget();

                if (auto func_target = dynamic_cast < Function * > (target)) //Call to a local function
                {
                    addEdge(instr -> getAddress(), f, func_target, true);
                    addFunctionRoot(func_target);
                    LOG(5, "DIR_FUNC " << std::hex << f -> getAddress() << " " << f -> getName() << " " << std::hex << func_target -> getAddress() << " " << func_target -> getName() << " " << instr -> getAddress());
                } else if (auto plt = dynamic_cast < PLTTrampoline * > (target)) //Call to a library function called through PLt
                {
                    if (auto ext_target = dynamic_cast < Function * > (plt -> getTarget())) {
                        if (ext_target)
                            addEdge(instr -> getAddress(), f, ext_target, true);
                        addFunctionRoot(ext_target);
                        LOG(5, "PLT " << std::hex << f -> getAddress() << " " << std::hex << ext_target -> getAddress() << " " << f -> getName() << " " << ext_target -> getName());

                    }
                } else if (auto i = dynamic_cast < Instruction * > (target)) //Call/jump to an instruction
                {
                    auto gp = static_cast < Function * > (i -> getParent() -> getParent());
                    if (gp) {
                        if (f -> getName() != gp -> getName()) {
                            LOG(5, "CFI at " << f -> getName() << " : " << instr -> getAddress() << " pointing to " << i -> getAddress() << endl);
                            addEdge(instr -> getAddress(), f, gp, true);
                        }
                    }
                }
            }

        }
    }

    visited_direct.insert(f);

}

Instruction * IPCallGraph::findInstructionInFunction(Function * func, address_t addr) {
    for (auto block: CIter::children(func)) {
        for (auto instr: CIter::children(block)) {
            if (instr -> getAddress() == addr) {
                return instr;
            }
        }
    }
    return NULL;
}

bool IPCallGraph::handleArgumentFnPtr(int reg, Function * f, Instruction * instr, Function * atfunc) {
    // Check the member cache, which is safer than a static cache.
    auto key = std::make_tuple(reg, f, instr);
    if (handle_arg_cache.count(key)) {
        LOG(1, "$$$ RETURN CACHED RESULT " << f -> getName() << " " << atfunc -> getName() << " " << reg << " " << handle_arg_cache.at(key));
        return handle_arg_cache.at(key);
    }

    auto ipnode = getNode(f);
    if (ipnode == NULL) {
        return false;
    }

    bool result = false;
    bool flag = true;
    bool found = false;
    auto direct_children = ipnode -> getDirectChildren();
    auto it = direct_children.find(instr -> getAddress());

    if (it == direct_children.end()) {
        LOG(1, "No function invokation within " << f -> getName() << " @ " << std::hex << instr -> getAddress());
        handle_arg_cache[key] = false;
        return false;
    }
    // Loop through all functions called at this site
    for (auto s: * (it -> second)) {
        auto ch_func = s -> getFunction();
        LOG(1, "FDF ARGS_EXAMINING_FUNC " << atfunc -> getName() << " " << ch_func -> getName());

        found = false;
        auto working = df.getWorkingSet(ch_func);

        typedef TreePatternCapture < TreePatternTerminal < TreeNodePhysicalRegister >> RegisterValue;

        found = false;
        for (auto bl: CIter::children(ch_func)) {
            for (auto ins: CIter::children(bl)) {
                auto state = working -> getState(ins);
                for (auto & def: state -> getRegDefList()) {
                    TreeCapture cap;
                    if (RegisterValue::matches(def.second, cap)) {
                        auto reg2 = dynamic_cast < TreeNodePhysicalRegister * > (cap.get(0)) -> getRegister();
                        if (reg2 == reg) //First instruction where reg is referenced
                        {
                            //startState = state;         //State found
                            auto use1 = state -> getRegUse(def.first);
                            auto use2 = state -> getRegUse(reg2);
                            for (auto u: use1) {
                                auto tempFlag = searchDownDef(u, def.first, atfunc);
                                LOG(20, std::hex << instr -> getAddress() << " Received " << tempFlag);
                                flag = tempFlag & flag;
                            }
                            for (auto u: use2) {
                                auto tempFlag = searchDownDef(u, reg2, atfunc);
                                LOG(20, std::hex << instr -> getAddress() << " Received " << tempFlag);
                                flag = tempFlag & flag;
                            }
                            LOG(1, "FDF ARGS_REG_USE_FOUND " << atfunc -> getName() << " " << ch_func -> getName());
                            found = true;
                            break;
                        }
                    }
                }
                if (!found) {
                    auto treenode = state -> getMemDef(reg);
                    if (treenode != NULL) //Handling cases when assigned to a memory address
                    {
                        //cout<<"WARNING : WRITE TO MEMORY DETECTED @ "<<std::hex<<state->getInstruction()->getAddress()<<endl;
                        LOG(1, "FDF ARGS_MEMORY_WRITE " << atfunc -> getName() << " " << ch_func -> getName());
                        InstrDumper instrdumper(ins -> getAddress(), INT_MIN);
                        ins -> getSemantic() -> accept( & instrdumper);

                        //Case 2.1 : Tracking value through memory when memuselist is available
                        bool enteredFlag = false;
                        flag = true;
                        //Get the address corresponding to treenode
                        for (auto & mu: state -> getMemUse(reg)) {
                            enteredFlag = true;
                            auto tempFlag = searchDownDef(mu, -1, atfunc);
                            flag = tempFlag & flag;
                        }
                        state -> dumpState();
                        if (!enteredFlag) {
                            handle_arg_cache[key] = false;
                            return false;
                        }
                        found = true;

                    }
                    LOG(1, "FDF ARGS_NO_REG_USE " << atfunc -> getName() << " " << ch_func -> getName());
                } else
                    break;
            }
        }
        //Check for cases where this argument flows to a call/jmp
        //Check for the last instruction of first block
        int bl_iter = 0;
        Instruction * lastinstr = NULL;
        bool regFlag = false;
        for (auto bl: CIter::children(ch_func)) {
            if (bl_iter > 0)
                break;
            for (auto ins: CIter::children(bl)) {
                auto st = working -> getState(ins);
                if (st -> getRegDef(reg) != NULL) {
                    regFlag = true;
                    break;
                }
                lastinstr = ins;
            }
            if (regFlag)
                break;
            bl_iter++;

        }
        if (!regFlag) {
            if (auto cfi = dynamic_cast < ControlFlowInstruction * > (lastinstr -> getSemantic())) {
                auto link = cfi -> getLink();
                auto target = link -> getTarget();
                if (auto func_target = dynamic_cast < Function * > (target)) //Ends with a direct call/jump
                {
                    //cout<<std::hex<<lastinstr->getAddress()<<" targets "<<func_target->getName()<<endl;
                    auto lastflag = handleArgumentFnPtr(reg, ch_func, lastinstr, atfunc);
                    LOG(1, "FDF ARGS_FIRST_CALL " << lastflag << " " << flag << " " << found << " " << atfunc -> getName() << " " << ch_func -> getName() << " " << std::hex << instr -> getAddress());

                    if (found) {
                        lastflag = flag & lastflag;
                    }
                    LOG(1, "FDF ARGS_FIRST_CALL_1 " << lastflag << " " << atfunc -> getName() << " " << ch_func -> getName());
                    handle_arg_cache[key] = lastflag;
                    return lastflag;

                }

            }
            if (auto ici = dynamic_cast < IndirectCallInstruction * > (lastinstr -> getSemantic())) //If is an argument to indirect call, return false
            {
                handle_arg_cache[key] = false;
                return false;
            }
        }
        if (found)
            break;
        //Case 2.2 : Checks for tail jump
        lastinstr = NULL;
        for (auto bl: CIter::children(ch_func)) {
            for (auto ins: CIter::children(bl)) {
                lastinstr = ins;
            }
        }

        auto lastinstrSemantic = lastinstr -> getSemantic();
        if (auto cfi = dynamic_cast < ControlFlowInstruction * > (lastinstr -> getSemantic())) {
            auto link = cfi -> getLink();
            auto target = link -> getTarget();
            if (auto func_target = dynamic_cast < Function * > (target)) {
                LOG(1, "TAIL JUMP @ " << ch_func -> getName() << std::hex << lastinstr -> getAddress());
                auto lastflag = handleArgumentFnPtr(reg, ch_func, lastinstr, atfunc);
                return lastflag;
            }
        }

        //Check if the reg value is used in any indirect jumps
        for (auto bl: CIter::children(ch_func)) {
            for (auto ins: CIter::children(bl)) {
                auto ins_semantic = ins -> getSemantic();
                if (auto ij = dynamic_cast < IndirectJumpInstruction * > (ins_semantic)) {
                    if (ij -> getRegister() != X86_REG_RIP) {
                        int jmp_reg = X86Register::convertToPhysical(ij -> getRegister());

                        if (reg == jmp_reg) {
                            auto ijump_state = working -> getState(ins);
                            auto ijump_ref_reg = ijump_state -> getRegRef(reg);
                            if (ijump_ref_reg.size() == 0) //This handles when AT is passed as argument to a function and is directly used in ijump. There won't be any reg references for that register. It is done in this way because usedef chain cannot capture the first use of register in ijump
                            {
                                found = true;
                                LOG(1, "FDF USED_IN_IJUMP " << atfunc -> getName() << " used in ijump " << ch_func -> getName() << " @ instr " << std::hex << ins -> getAddress());
                                handle_arg_cache[key] = true;
                                return true;
                            }
                        }
                    }
                }

            }
        }

    }

    if (!found) {
        LOG(1, "FDF ARGS_NO_REG_USE " << atfunc -> getName());
        handle_arg_cache[key] = false;
        return false;
    }
    // Store result in the member cache and return.
    handle_arg_cache[key] = flag;
    return flag;
}

bool IPCallGraph::handleReturnInstruction(UDState * state, int reg1, Function * atfunc) {
    auto instr = state -> getInstruction();
    auto cur_func = (Function * ) instr -> getParent() -> getParent();
    if (reg1 != 0) {
        LOG(1, "FDF NO_USE_END_OF_FUNC " << atfunc -> getName() << " " << cur_func -> getName());
        return true;
    }

    bool flag = true;
    LOG(1, "FDF ENDS_IN_RETURN " << atfunc -> getName() << " " << cur_func -> getName());
    if (cur_func -> isIFunc()) {
        LOG(1, cur_func << " is an IFUNC. Returning");
        return 0;
    }
    auto ipnode = getNode(cur_func);
    if (ipnode == NULL) {
        LOG(1, "Could not find call graph node for function " << cur_func -> getName());
        return false;
    }
    ipnode -> addATReturn(atfunc);
    for (const auto & parent_call_info: ipnode -> getParentWithType()) {
        address_t call_site_address;
        IPCallGraphNode * caller_node;
        tie(call_site_address, caller_node) = parent_call_info.first;

        bool ptype = parent_call_info.second;

        auto caller_func = caller_node -> getFunction();
        if (ptype == false)
            continue;
        Instruction * call_instr = findInstructionInFunction(caller_func, call_site_address);

        auto pworking = df.getWorkingSet(caller_func);
        auto caller_state = pworking -> getState(call_instr);
        auto tempflag = searchDownDef(caller_state, reg1, atfunc);
        flag = flag & tempflag;

    }
    return flag;
}

bool IPCallGraph::handleIcallOrIjump(UDState * state, int reg1, Function * atfunc) {

    auto instr = state -> getInstruction();
    auto cur_func = (Function * ) instr -> getParent() -> getParent();
    if (reg1 == 7 || reg1 == 6 || reg1 == 2 || reg1 == 1 || reg1 == 8 || reg1 == 9) //Argument to indirect call?
    {
        LOG(1, "FDF ARGS_TO_ICALL " << atfunc -> getName() << " " << cur_func -> getName());
        return false;
    } else //Flowing into an indirect call. Adding as an edge at this indirect call
    {
        LOG(1, "FDF USED_IN_ICALL " << atfunc -> getName() << " used in icall " << cur_func -> getName() << " @ instr " << std::hex << instr -> getAddress());
        addEdge(instr -> getAddress(), cur_func, atfunc, false);
        return true;
    }
}

bool IPCallGraph::handleDirectCall(UDState * state, ControlFlowInstruction * cfi, int reg1, Function * atfunc) {
    auto mnemonic = cfi -> getMnemonic();
    auto instr = state -> getInstruction();
    auto cur_func = (Function * ) instr -> getParent() -> getParent();

    if (reg1 == 7 || reg1 == 6 || reg1 == 2 || reg1 == 1 || reg1 == 8 || reg1 == 9) //Argument to CFI?
    {
        LOG(1, "FDF USED_AS_ARGS_TO_CALL " << atfunc -> getName() << " used as args from callerfn " << cur_func -> getName() << " @ " << std::hex << instr -> getAddress());
        bool res = handleArgumentFnPtr(reg1, cur_func, instr, atfunc);
        return res;
    }
    LOG(1, "FDF USED_IN_CALL " << atfunc -> getName() << " " << cur_func -> getName());
    return true;
}

bool IPCallGraph::handleDataLinked(UDState * state, int reg1, Function * atfunc) {
    auto instr = state -> getInstruction();
    auto cur_func = (Function * ) instr -> getParent() -> getParent();
    if (reg1 == 7 || reg1 == 6 || reg1 == 2 || reg1 == 1 || reg1 == 8 || reg1 == 9) //Argument to data link instruction
    {
        LOG(1, "FDF ENDS_IN_DFD " << atfunc -> getName() << " " << cur_func -> getName());
        return false;
    }

    LOG(1, "FDF DFD_NOT_ARGS " << atfunc -> getName() << " " << cur_func -> getName());
    return true;
}

bool IPCallGraph::handleRegisterDefinition(UDState * state, int reg1, Function * atfunc, bool & out_result) {
    bool regFlag = false;
    bool flag = true;
    int reg = -1;

    auto instr = state -> getInstruction();
    auto cur_func = (Function * ) instr -> getParent() -> getParent();
    for (auto & def: state -> getRegDefList()) {
        regFlag = true;
        reg = def.first;

        if (reg1 != -2 && reg1 != -1) //Handling the starting call of this function when reg1 value is not set
        {
            typedef TreePatternCapture < TreePatternTerminal < TreeNodePhysicalRegister >> RegisterValue;
            TreeCapture cap;
            if (RegisterValue::matches(def.second, cap)) {
                auto reg2 = dynamic_cast < TreeNodePhysicalRegister * > (cap.get(0)) -> getRegister();
                if (reg2 != reg1) {
                    LOG(1, "FDF REGDEF_MISMATCH1 " << atfunc -> getName() << " " << cur_func -> getName());
                    out_result = false; // Set the out-parameter
                    return true;
                }
            }
        }

        for (auto & use: state -> getRegUse(reg)) {
            auto tempFlag = searchDownDef(use, reg, atfunc);
            flag = flag & tempFlag;
        }
    }

    if (regFlag) {
        out_result = flag; // Set the out-parameter with the final flag
        LOG(1, "FDF RETURN_FROM_REGFLAG " << atfunc -> getName() << " " << flag << " " << cur_func -> getName());
        return true; // Signal that we are done and have a result
    }

    //  If we reach here, we have no conclusive answer. Signal the caller to continue.
    return false;
}

bool IPCallGraph::handleMemoryDefinition(UDState * state, int reg1, Function * atfunc) {
    auto instr = state -> getInstruction();
    auto cur_func = (Function * ) instr -> getParent() -> getParent();
    bool memFlag = false;
    bool flag = true;
    for (auto & def: state -> getMemDefList()) //If memory definition is found, return false
    {
        if (def.first != reg1) //If reg1 not used in memory definition, then we can return true
        {
            LOG(1, "FDF NOT_ENDING_IN_MEMDEF " << atfunc -> getName() << " " << cur_func -> getName());
            flag = true;
        } else {
            //cout<<"******** USES OF "<<std::dec<<reg1<<" AT "<<std::hex<<state->getInstruction()->getAddress()<<endl;
            // Case 2.1 : Handling values through memory when mem use list is available
            flag = true;
            bool enteredFlag = false;
            for (auto & mu: state -> getMemUse(reg1)) {
                //cout<<"*********** Found memuse of "<<std::dec<<reg<<" in "<<std::hex<<mu->getInstruction()->getAddress()<<endl;
                enteredFlag = true;
                auto tempFlag = searchDownDef(mu, -1, atfunc); //Handling special case where memory use flows to regdef.. the register is not matched in this case and hence -1
                flag = tempFlag & flag;
            }
            if (!enteredFlag) //There is a memory definition, but no uses of memory found. We cannot confirm if the value is used or not
                flag = false;

        }
    }
    LOG(1, "FDF RETURN_FROM_MEMDEF_END " << atfunc -> getName());
    return flag;
}
bool IPCallGraph::searchDownDef(UDState * state, int reg1, Function * atfunc) {

    // Efficient search of visited_states
    auto key = std::make_tuple(state -> getInstruction(), reg1);
    if (visited_states.count(key)) {
        return true; // Already visited, assume success to break cycle
    }
    visited_states.insert(key);

    auto instr = state -> getInstruction();
    auto semantic = instr -> getSemantic();

    // Dispatch to the correct handler based on instruction type
    // Handle return instruction
    if (auto return_instr = dynamic_cast < ReturnInstruction * > (semantic)) {
        return handleReturnInstruction(state, reg1, atfunc);
    } else if (auto ici = dynamic_cast < IndirectCallInstruction * > (semantic)) {
        return handleIcallOrIjump(state, reg1, atfunc);
    } else if (auto iji = dynamic_cast < IndirectJumpInstruction * > (semantic)) {
        if (!iji -> isForJumpTable()) {
            return handleIcallOrIjump(state, reg1, atfunc);
        }
    } else if (dynamic_cast < DataLinkedControlFlowInstruction * > (semantic)) {
        return handleDataLinked(state, reg1, atfunc);
    } else if (auto cfi = dynamic_cast < ControlFlowInstruction * > (semantic)) {
        // This handles direct calls and jumps after the more specific cases
        return handleDirectCall(state, cfi, reg1, atfunc);
    }

    bool regdef_result;

    // Call the helper. If it returns true, we have our final answer.
    if (handleRegisterDefinition(state, reg1, atfunc, regdef_result)) {
        return regdef_result;
    }
    //If it flows to a memory address
    return handleMemoryDefinition(state, reg1, atfunc);
}

bool IPCallGraph::forwardDataFlow(Function * f, Instruction * instr, Function * atfunc) {
    auto working = df.getWorkingSet(f);
    auto state = working -> getState(instr);

    LOG(1, "FDF ENTER " << atfunc -> getName() << std::hex << instr -> getAddress());
    auto res = searchDownDef(state, -2, atfunc); //We don't have a register value to pass, so passing -2
    visited_states.clear();
    LOG(1, "FDF EXIT " << atfunc -> getName() << std::hex << instr -> getAddress());
    return res;
}

void IPCallGraph::findATList(Function * f) {
    LOG(20, "Finding AT list of " << f -> getName() << " " << f -> getAddress());
    if (visited_direct.count(f) == 0)
        findDirectEdges(f);

    if (visited_AT.count(f) != 0)
        return;
    for (auto bl: CIter::children(f)) {
        for (auto instr: CIter::children(bl)) {
            auto semantic = instr -> getSemantic();
            if (auto cfi = dynamic_cast < ControlFlowInstruction * > (semantic)) {
                LOG(20, "Control Flow Instruction : " << std::hex << instr -> getAddress());

                continue;
            } else if (auto li = dynamic_cast < LinkedInstruction * > (semantic)) {
                auto link = li -> getLink();
                LOG(20, "linked instructin " << std::hex << instr -> getAddress() << " " << f -> getName() << " " << f -> getAddress() << " " << (f -> getParent() -> getParent() -> getName()));
                LOG(20, "LINK TYPE " << typeid( * link).name());
                if (!link)
                    continue;

                auto target = link -> getTarget();
                auto targetAddress = link -> getTargetAddress();
                LOG(20, "Target Address : " << std::hex << targetAddress);

                if (auto func_target = dynamic_cast < Function * > (target)) {
                    LOG(20, "AT func at : " << std::hex << instr -> getAddress() << " targetting func " << func_target -> getAddress() << " " << func_target -> getName());

                    addATFunction(instr -> getAddress(), f, func_target);
                    addFunctionRoot(func_target);
                    LOG(5, " " << std::hex << func_target -> getAddress() << " " << func_target -> getName() << " DIRECT FUNC");

                    if (!icanalysisFlag) {
                        globalATList.insert(func_target);
                    } else {
                        auto res = forwardDataFlow(f, instr, func_target);
                        //cout<<"Received  Flag : "<<res<<endl;
                        if (!res) //Cannot be filtered
                        {
                            globalATList.insert(func_target);
                        }

                    }
                } else if (auto plt = dynamic_cast < PLTTrampoline * > (target)) {
                    if (auto plt_target = dynamic_cast < Function * > (plt -> getTarget())) {
                        LOG(20, "AT func at : " << std::hex << instr -> getAddress() << " targetting plt " << plt_target -> getAddress() << " " << plt_target -> getName());

                        addATFunction(instr -> getAddress(), f, plt_target);
                        addFunctionRoot(plt_target);
                        LOG(5, " " << std::hex << plt_target -> getAddress() << " " << plt_target -> getName() << " DIRECT PLT");
                        if (!icanalysisFlag) {
                            globalATList.insert(plt_target);
                        } else {
                            auto res = forwardDataFlow(f, instr, plt_target);
                            if (!res) //Cannot be filtered
                            {
                                globalATList.insert(plt_target);
                            }
                        }
                    } else {
                        LOG(1, "plt " << plt -> getName() << " not resolved to a function in " << f -> getName());
                    }
                } else if (DataSection * ds = dynamic_cast < DataSection * > (target)) {
                    LOG(20, "Refering a datasection " << ds -> getName());
                    //Skip instructions that write a value to a data address
                    //Eg: movq         %rcx, 0x5182b2f(%rip)

                    auto assembly = semantic -> getAssembly();
                    auto operands = assembly -> getAsmOperands() -> getOperands();
                    if (assembly -> getId() == X86_INS_MOV || assembly -> getId() == X86_INS_CMP) {
                        const auto & operands = assembly -> getAsmOperands() -> getOperands();

                        if ((operands[0].type == X86_OP_IMM || operands[0].type == X86_OP_REG) && operands[1].type == X86_OP_MEM) {
                            /*LOG(1,"Skipping instruction "<<std::hex<<instr->getAddress()<< " as it is a mov of value to a data. No function address is loaded");
								GroupRegistry::getInstance()->applySetting("chunk", 20);
				                                GroupRegistry::getInstance()->applySetting("disasm", 20);
                                			        InstrDumper instrdumper(instr->getAddress(), INT_MIN);
				                                instr->getSemantic()->accept	(&instrdumper);
                                				GroupRegistry::getInstance()->applySetting("chunk", -1);
				                                GroupRegistry::getInstance()->applySetting("disasm", -1);
								*/
                            continue;
                        }
                    }
                    set < address_t > visited;
                    auto mod = (Module * ) f -> getParent() -> getParent();
                    auto it = find(modulesWithSymbols.begin(), modulesWithSymbols.end(), mod);
                    if (it != modulesWithSymbols.end()) {
                        LOG(20, "Parse data");
                        /*
        		          GroupRegistry::getInstance()->applySetting("chunk", 20);
		                  GroupRegistry::getInstance()->applySetting("disasm", 20);
	                          InstrDumper instrdumper(instr->getAddress(), INT_MIN);
              			  instr->getSemantic()->accept(&instrdumper);
			          GroupRegistry::getInstance()->applySetting("chunk", -1);
                                  GroupRegistry::getInstance()->applySetting("disasm", -1);
     			          */
                        parseData(mod, instr, f, ds, targetAddress, & visited);
                    } else {
                        LOG(20, "Parse data without symbols");

                        parseDataWithNoSymbols(mod, instr -> getAddress(), f, ds);
                    }
                }
            }

            if (auto ici = dynamic_cast < IndirectCallInstruction * > (semantic)) {
                addIndirectSource(instr -> getAddress(), f);
            } else if (auto iji = dynamic_cast < IndirectJumpInstruction * > (semantic)) {
                if (!iji -> isForJumpTable()) {
                    addIndirectSource(instr -> getAddress(), f);
                }
            } else if (auto dlcfi = dynamic_cast < DataLinkedControlFlowInstruction * > (semantic)) {
                LOG(20, "Data linked control flow instruction : " << std::hex << instr -> getAddress());
                auto link = dlcfi -> getLink();
                if (!link)
                    continue;
                LOG(20, "dl LINK TYPE " << typeid( * link).name());
                auto target = link -> getTarget();
                if (!target)
                    continue;
                auto targetAddress = link -> getTargetAddress();

                addIndirectSource(instr -> getAddress(), f);
                if (DataSection * ds = dynamic_cast < DataSection * > (target)) {
                    LOG(20, "Target DL" << typeid( * target).name() << std::hex << " " << targetAddress);
                    set < address_t > visited;
                    auto mod = (Module * ) f -> getParent() -> getParent();
                    auto it = find(modulesWithSymbols.begin(), modulesWithSymbols.end(), mod);
                    if (it != modulesWithSymbols.end()) {
                        LOG(20, "Parse data");
                        /*GroupRegistry::getInstance()->applySetting("chunk", 20);
		                  GroupRegistry::getInstance()->applySetting("disasm", 20);
                		  InstrDumper instrdumper(instr->getAddress(), INT_MIN);
		                  instr->getSemantic()->accept(&instrdumper);
		                  GroupRegistry::getInstance()->applySetting("chunk", -1);
		                  GroupRegistry::getInstance()->applySetting("disasm", -1);*/

                        parseData(mod, instr, f, ds, targetAddress, & visited);
                    } else {
                        LOG(20, "Parse data without symbols");

                        parseDataWithNoSymbols(mod, instr -> getAddress(), f, ds);
                    }
                } else {
                    LOG(20, "DIFFERENT " << typeid( * target).name() << std::hex << " " << targetAddress);
                }

            }
        }
    }
    visited_AT.insert(f);

}

void IPCallGraph::parseDataWithNoSymbols(Module *module, address_t instrAddr, Function *f, DataSection *ds)
{
    if(ds->getType() != DataSection::TYPE_DATA)
    {
        LOG(20, "DataSection "<<ds->getName()<<" not DATA");
        return;
    }
    //Find all function pointers in data section
    auto pos = isModuleVisited.find(module);
    bool fl = false;
    if(pos != isModuleVisited.end())
    {
        fl = isModuleVisited[module][ds];
    }
    if(fl == false)
    {
        set<Function*> s;
        std::vector<DataSection*> dsVec;
        dsVec.push_back(ds);
        LOG(20, "Adding "<<ds->getName()<<" at 0");
        for(size_t i = 0; i < dsVec.size(); i++)
        {
            auto d = dsVec[i];
            auto pos = isModuleVisited.find(module);
            if(pos != isModuleVisited.end())
                if(isModuleVisited[module][d])
                    continue;
            LOG(20, "Adding all AT from section " << d << " " << d->getName()<<" in module "<<module->getName()<<" "<<dsVec.size());
            for(auto dv : CIter::children(d))
            {
                auto dvLink = dv->getDest();
                if(dvLink)
                {
                    auto dvTarget = dvLink->getTarget();
                    if(dvTarget)
                    {
                        if(Function* global_fun = dynamic_cast<Function*>(dvTarget))
                        {
                            addFunctionRoot(global_fun);
                            LOG(5, " "<<std::hex<<global_fun->getAddress()<<" "<<global_fun->getName()<<" ALL DATA");
                            globalATList.insert(global_fun);
                            s.insert(global_fun);
                        }
                        else if(auto plt = dynamic_cast<PLTTrampoline *>(dvTarget))
                        {
                            if(auto plt_target = dynamic_cast<Function *>(plt->getTarget()))
                            {
                                addFunctionRoot(plt_target);
                                LOG(5, " "<<std::hex<<plt_target->getAddress()<<" "<<plt_target->getName()<<" ALL DATA");
                                globalATList.insert(plt_target);
                                s.insert(plt_target);
                            }
                            else
                            {
                                LOG(5, "plt "<<plt->getName()<<" not resolved to a function in "<<f->getName());
                            }
                        }
                        else if(auto data_section = dynamic_cast<DataSection *>(dvTarget))
                        {
                            if(data_section->getType() != DataSection::TYPE_DATA)
                                continue;
                            bool existing_ds = std::find(dsVec.begin(), dsVec.end(), data_section) != dsVec.end();
                            if(!existing_ds)
                            {
                                LOG(20, "Adding "<<data_section->getName()<<" at "<<dsVec.size());
                                dsVec.push_back(data_section);
                                for(size_t k = 0; k < dsVec.size(); k++)
                                {
                                    LOG(20, "DS Array "<<k);
                                    if(dsVec[k] != NULL)
                                    {
                                        LOG(20, "DS Array "<<dsVec[k]);
                                        LOG(20, "DS Array "<<dsVec[k]->getName());
                                    }
                                    else
                                        LOG(20, "DS Array NULL");
                                    LOG(20, "DS Array "<<module->getName());
                                }
                            }
                        }
                    }
                }
            }
            isModuleVisited[module][d] = true;
        }
        ATInData[module][ds] = s;
    }
    for(auto e : ATInData[module][ds])
    {
        addATFunction(instrAddr, f, e);
    }
}

const IPCallGraph::DataSectionIndex& IPCallGraph::getOrBuildDataSectionIndex(DataSection * ds) {
    auto it = dsIndexCache.find(ds);
    if (it != dsIndexCache.end()) {
        return it -> second;
    }
    DataSectionIndex idx;
    size_t origIdx = 0;
    for (auto gl: ds -> getGlobalVariables()) {
        auto st = gl -> getAddress();
        auto sz = gl -> getSize();
        if (sz > 0) {
            idx.globals.push_back({st, st + sz, st + sz, origIdx});
        }
        ++origIdx;
    }
    std::sort(idx.globals.begin(), idx.globals.end(),
        [](const DataSectionIndex::GlobalRange& a, const DataSectionIndex::GlobalRange& b) {
            if (a.start != b.start) return a.start < b.start;
            return a.origIdx < b.origIdx;
        });
    address_t curMaxEnd = 0;
    for (auto& g: idx.globals) {
        if (g.end > curMaxEnd) curMaxEnd = g.end;
        g.maxEnd = curMaxEnd;
    }
    for (auto dv: CIter::children(ds)) {
        idx.dataVars.emplace_back(dv -> getAddress(), dv);
    }
    std::sort(idx.dataVars.begin(), idx.dataVars.end(),
        [](const std::pair<address_t, DataVariable*>& a, const std::pair<address_t, DataVariable*>& b) {
            return a.first < b.first;
        });
    auto res = dsIndexCache.emplace(ds, std::move(idx));
    return res.first -> second;
}

void IPCallGraph::collectDataATFuncs(DataSection * ds, address_t targetAddress, set < address_t > * visited, std::vector < Function * > & outFuncs) {
    if (visited -> count(targetAddress) != 0) {
        return;
    }
    if (ds -> getType() != DataSection::TYPE_DATA) {
        return;
    }
    visited -> insert(targetAddress);

    const auto& idx = getOrBuildDataSectionIndex(ds);
    address_t start_addr = targetAddress;
    address_t end_addr = targetAddress;
    bool isGlobal = false;

    if (!idx.globals.empty()) {
        auto ub = std::upper_bound(idx.globals.begin(), idx.globals.end(), targetAddress,
            [](address_t addr, const DataSectionIndex::GlobalRange& r) { return addr < r.start; });
        size_t bestOrigIdx = std::numeric_limits<size_t>::max();
        for (ptrdiff_t i = (ub - idx.globals.begin()) - 1; i >= 0; --i) {
            const auto& g = idx.globals[i];
            if (g.maxEnd <= targetAddress) break;
            if (targetAddress >= g.start && targetAddress < g.end) {
                if (g.origIdx < bestOrigIdx) {
                    bestOrigIdx = g.origIdx;
                    start_addr = g.start;
                    end_addr = g.end;
                    isGlobal = true;
                }
            }
        }
    }

    auto dvIt = std::lower_bound(idx.dataVars.begin(), idx.dataVars.end(), start_addr,
        [](const std::pair<address_t, DataVariable*>& p, address_t addr) { return p.first < addr; });
    for (; dvIt != idx.dataVars.end(); ++dvIt) {
        address_t dvAddr = dvIt -> first;
        if (isGlobal) {
            if (dvAddr >= end_addr) break;
        } else {
            if (dvAddr != targetAddress) break;
        }
        DataVariable* dv = dvIt -> second;
        auto dvLink = dv -> getDest();
        if (!dvLink) continue;
        auto dvTarget = dvLink -> getTarget();
        if (!dvTarget) continue;
        if (Function * global_fun = dynamic_cast < Function * > (dvTarget)) {
            outFuncs.push_back(global_fun);
        } else if (auto plt = dynamic_cast < PLTTrampoline * > (dvTarget)) {
            if (auto plt_target = dynamic_cast < Function * > (plt -> getTarget())) {
                outFuncs.push_back(plt_target);
            }
        } else if (DataSection * global_data = dynamic_cast < DataSection * > (dvTarget)) {
            collectDataATFuncs(global_data, dvLink -> getTargetAddress(), visited, outFuncs);
        }
    }
}

void IPCallGraph::parseData(Module * module, Instruction * instr, Function * f, DataSection * ds, address_t targetAddress, set < address_t > * visited) {
    address_t instrAddr = instr -> getAddress();
    if (visited -> count(targetAddress) != 0) {
        LOG(20, "Target address " << targetAddress << " already visited");
        return;
    }
    if (ds -> getType() != DataSection::TYPE_DATA) {
        LOG(20, "DataSection " << ds -> getName() << " not DATA");
        return;
    }
    LOG(20, "Search for " << std::hex << targetAddress << " from " << std::hex << instrAddr << " in DS " << ds -> getName() << " " << ds -> getType());
    LOG(20, "module is " << module -> getName());

    const auto& idx = getOrBuildDataSectionIndex(ds);
    address_t start_addr = targetAddress;
    address_t end_addr = targetAddress;
    bool isGlobal = false;

    if (!idx.globals.empty()) {
        auto ub = std::upper_bound(idx.globals.begin(), idx.globals.end(), targetAddress,
            [](address_t addr, const DataSectionIndex::GlobalRange& r) { return addr < r.start; });
        size_t bestOrigIdx = std::numeric_limits<size_t>::max();
        for (ptrdiff_t i = (ub - idx.globals.begin()) - 1; i >= 0; --i) {
            const auto& g = idx.globals[i];
            if (g.maxEnd <= targetAddress) break;
            if (targetAddress >= g.start && targetAddress < g.end) {
                if (g.origIdx < bestOrigIdx) {
                    bestOrigIdx = g.origIdx;
                    start_addr = g.start;
                    end_addr = g.end;
                    isGlobal = true;
                }
            }
        }
    }

    if (visited -> empty()) {
        DataParseKey key{ds, start_addr, end_addr, isGlobal};
        auto cacheIt = parsedDataATCache.find(key);
        if (cacheIt != parsedDataATCache.end()) {
            for (Function* fn: cacheIt -> second) {
                addATFunction(instrAddr, f, fn);
            }
            return;
        }
        std::vector<Function*> collected;
        collectDataATFuncs(ds, targetAddress, visited, collected);
        std::sort(collected.begin(), collected.end());
        collected.erase(std::unique(collected.begin(), collected.end()), collected.end());
        for (Function* fn: collected) {
            addATFunction(instrAddr, f, fn);
            addFunctionRoot(fn);
            globalATList.insert(fn);
        }
        parsedDataATCache.emplace(key, std::move(collected));
        return;
    }

    std::vector<Function*> collected;
    collectDataATFuncs(ds, targetAddress, visited, collected);
    for (Function* fn: collected) {
        addATFunction(instrAddr, f, fn);
        addFunctionRoot(fn);
        globalATList.insert(fn);
    }
}

void IPCallGraph::generateDirectCallGraph() {
    checkForSymbols();
    findData();

    while (!functionRoots.empty()) {
        auto next = functionRoots.front();
        functionRoots.pop_front();
        functionRootSet.erase(next);
        findDirectEdges(next);
    }

    for (Function * func: visited_direct) {
        addFunctionRoot(func);
    }

    while (!functionRoots.empty()) {
        auto next = functionRoots.front();
        functionRoots.pop_front();
        functionRootSet.erase(next);
        findATList(next);
    }

}

void IPCallGraph::generate() {
    checkForSymbols();
    findData();
    auto start = high_resolution_clock::now();
    while (!functionRoots.empty()) {
        auto next = functionRoots.front();
        functionRoots.pop_front();
        functionRootSet.erase(next);
        findDirectEdges(next);
    }
    auto stop = high_resolution_clock::now();
    auto duration = duration_cast < seconds > (stop - start);
    std::cerr << "Direct Edges computation: " << std::dec << duration.count() << " seconds" << endl;
    LOG(1, "SIZE OF VISITED DIRECT " << visited_direct.size());
    start = high_resolution_clock::now();
    for (Function * func: visited_direct) {
        LOG(1, "ADD VISITED DIRECT FUNC AS ROOT " << func -> getName());
        addFunctionRoot(func);
    }

    while (!functionRoots.empty()) {
        auto next = functionRoots.front();
        functionRoots.pop_front();
        functionRootSet.erase(next);
        findATList(next);
    }
    stop = high_resolution_clock::now();
    duration = duration_cast < seconds > (stop - start);
    std::cerr << "AT List computation: " << std::dec << duration.count() << " seconds" << endl;

    start = high_resolution_clock::now();
    if (icanalysisFlag) {
        SyspartUtility spUtil(program, this, 1);
        spUtil.initialize();
        bool resolved = false;
        do {
            resolved = false;
            spUtil.prev_resolvedFns = spUtil.new_resolvedFns;
            spUtil.new_resolvedFns.clear();
            spUtil.iter++;
            for (auto n: nodeMap) {
                bool fl = spUtil.findIndirectCallTargets(n.second);
                resolved = resolved | fl;
            }
        } while (resolved);
    }
    stop = high_resolution_clock::now();
    duration = duration_cast < seconds > (stop - start);
    std::cerr << "Indirect call target resolution:  " << std::dec << duration.count() << " seconds" << endl;
    start = high_resolution_clock::now();
    allAT.clear();
    unresolvedIndirectCallSites.clear();
    unresolvedIndirectCallers.clear();
    for (auto f: globalATList) {
        auto node_iter = nodeMap.find(f);
        IPCallGraphNode * node_f;
        if (node_iter == nodeMap.end()) {
            node_f = new IPCallGraphNode(f, listManager);
            LOG(15, f << " " << node_f << " " << std::hex << f -> getAddress() << " " << f -> getName());
            nodeMap[f] = node_f;
        } else {
            node_f = (node_iter) -> second;
        }

        allAT.insert(node_f);
    }

    std::vector<IPCallGraphNode*> allATVec(allAT.begin(), allAT.end());
    allATListPtr = listManager.getOrCreate(allATVec);
    for (auto* node_f: allAT) {
        node_f -> setAllATParentHub(&unresolvedIndirectCallSites, &unresolvedIndirectCallers);
    }

    for (auto n: nodeMap) {
        generateIndirectEdges(n.second);

    }
    stop = high_resolution_clock::now();
    duration = duration_cast < seconds > (stop - start);
    std::cerr << "Generate indirect call targets: " << std::dec << duration.count() << " seconds" << endl;
}

void IPCallGraph::checkForSymbols() {
    for (auto module: CIter::children(this -> program)) {
        auto elfSpace = module -> getElfSpace();
        auto symList = elfSpace -> getSymbolList();
        auto dynsymList = elfSpace -> getDynamicSymbolList();
        auto relocList = elfSpace -> getRelocList();
        LOG(20, "\n MODULE : " << module -> getName() << "\n");
        LOG(20, "\n SYM LIST : \n");
        if (symList != NULL) {
            modulesWithSymbols.push_back(module);
            for (auto it = symList -> begin(); it != symList -> end(); it++) {
                auto s = ( * it);
                LOG(20, "\n" << std::hex << s -> getAddress() << "\t" << s -> getName() << "\t" << s -> getType() << "\t" << s -> getSize());
            }
        }
        LOG(10, "\n*****DYN SYM LIST*** \n");
        if (dynsymList != NULL) {
            for (auto it = dynsymList -> begin(); it != dynsymList -> end(); it++) {
                auto s = ( * it);
                LOG(20, "\n" << std::hex << s -> getAddress() << "\t" << s -> getName() << "\t" << s -> getType() << "\t" << s -> getSize());
            }
        }

        LOG(20, "\n*****RELOC LIST*** \n");
        if (relocList != NULL) {
            for (auto it = relocList -> begin(); it != relocList -> end(); it++) {
                auto r = ( * it);
                LOG(20, "\n REL " << std::hex << r -> getAddress() << "\t" << r -> getType() << "\t" << r -> getAddend());
                auto s = r -> getSymbol();
                if (s != NULL) {
                    LOG(20, "\n SYM " << std::hex << s -> getAddress() << "\t" << s -> getName() << "\t" << s -> getType() << "\t" << s -> getSize());
                }
            }
        }

    }
}

Function * IPCallGraph::getNSSFunctionByName(string name) {
    Function * func_set = NULL;
    for (auto module: CIter::children(program)) {

        if (module -> getLibrary() -> getRole() != Library::ROLE_LIBC)
            continue;
        for (auto func: CIter::functions(module)) {
            if (func -> getName() == name) {
                func_set = func;
                break;
            }
        }
    }
    return func_set;
}
void IPCallGraph::resolveNss(ConductorSetup * setup) {

    setup -> getConductor() -> acceptInAllModules( & nss, false);

    // get libc library
    auto program = setup -> getConductor() -> getProgram();
    if (program -> getLibc() == nullptr) {
        LOG(1, "No libc found, skipping NSS detection --- parsing loader?");
        return;
    }
    auto libc = program -> getLibc() -> getLibrary();
    ElfDynamic edyn(program -> getLibraryList());
    for (auto & ns: nss.ns_info) {
        Module * mod = ns.module;
        string ext_sym_name = ns.ext_symb; //ext_sym_name is an external symbol in Module mod   	
        auto libneeded = ns.libneeded;
        for (auto needed: libneeded) {
            std::string soname = "libnss_" + needed.first + ".so.2"; //ext_sym_name is found in nss library soname
            std::string lib_path = edyn.findSharedObject(soname);
            if (lib_path == "") {
                continue;
            }
            edyn.addDependency(libc, soname);
            setup -> getConductor() -> parseLibraries();
            auto library = program -> getLibraryList() -> find(soname);
            if (!library) continue;
            auto module = library -> getModule();
            set < Function * > needed_funcs;
            for (auto fname: needed.second) {
                auto func = CIter::named(module -> getFunctionList()) -> find(fname);
                if (!func) {
                    LOG(1, "Looked for function with name " << fname <<
                        ", result: " << func);
                    func = CIter::named(module -> getFunctionList()) -> find(fname + "_r");
                }
                LOG(1,
                    "Looked for function with name " << fname <<
                    ", result: " << func);
                // hopefully we found one of those two, but it may not be present
                // in this NSS library.
                if (!func) continue;
                addFunctionRoot(func);
                needed_funcs.insert(func);
            }

            ns.resolved_nss_funcs[module] = needed_funcs;
        }
    }

    ResolvePLTPass resolvePLT(setup -> getConductor());
    program -> accept( & resolvePLT);

    CollapsePLTPass collapsePLT(setup -> getConductor());
    program -> accept( & collapsePLT);

}

void IPCallGraph::addNssEdges() {
    auto ns_info = nss.getNsInfo();
    for (auto ns: ns_info) {

        Module * mod = ns.module;
        string ext_sym_name = ns.ext_symb; //ext_sym_name is an external symbol in Module mod   	
        auto libneeded = ns.libneeded;
        auto resolvedFns = ns.resolved_nss_funcs;
        auto nss_func_obj = getNSSFunctionByName(ext_sym_name);
        if (nss_func_obj) {
            auto nss_ip_node = getNode(nss_func_obj);
            if (nss_ip_node) {
                auto parent_callsites = nss_ip_node -> getParentCallSites();
                for (auto pp: parent_callsites) {
                    auto parent_addr = pp.first;
                    auto parent_node = pp.second;

                    for (auto rr: resolvedFns) {
                        for (auto needed: rr.second) {
                            //cout<<"NSS Resolved Func : "<<needed->getName()<<"\n";
                            addEdge(parent_addr, parent_node -> getFunction(), needed, true);
                            //cout<<"\nNSS Edge from "<<parent_node->getFunction()<<" -> "<<needed->getName()<<"\n";
                        }
                    }
                }
            }
        } else {
            LOG(1, "\nFunction with " << ext_sym_name << " not found\n");
        }

    }
}