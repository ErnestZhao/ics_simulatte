"""各协议的 live 对端实现。

一个协议一个模块，模块里同时放**客户端侧**（怎么把这次交互真发出去）与
**服务端侧**（在命名空间里怎么应答），因为这两侧必须说同一种协议语义，分开
放迟早漂移。模块被导入时必须调用
:func:`icsgen.live.endpoint.register_endpoint` 登记自己 —— 登记表按协议名惰
性导入，所以这里不要放任何顶层的重依赖：外部协议栈（pymodbus / snap7 /
asyncua / bacpypes / pycomm3 / cpppo）都要在方法体内 import，装不上才能被
报错逻辑 catch 得住。

还没实现的协议不放文件就行：:func:`~icsgen.live.endpoint.get_endpoint` 探
测到模块不存在就说「这个协议还没有 live 对端」，生成时用 --mode synthetic。
"""
